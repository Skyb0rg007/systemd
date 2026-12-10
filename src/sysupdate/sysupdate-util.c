/* SPDX-License-Identifier: LGPL-2.1-or-later */

#include "sd-bus.h"

#include "bus-error.h"
#include "bus-locator.h"
#include "conf-files.h"
#include "constants.h"
#include "log.h"
#include "login-util.h"
#include "path-lookup.h"
#include "path-util.h"
#include "runtime-scope.h"
#include "set.h"
#include "string-util.h"
#include "strv.h"
#include "sysupdate-util.h"

int reboot_now(void) {
        _cleanup_(sd_bus_error_free) sd_bus_error error = SD_BUS_ERROR_NULL;
        _cleanup_(sd_bus_close_unrefp) sd_bus *bus = NULL;
        int r;

        r = sd_bus_open_system(&bus);
        if (r < 0)
                return log_error_errno(r, "Failed to open bus connection: %m");

        r = bus_call_method(bus, bus_login_mgr, "RebootWithFlags", &error, /* ret_reply= */ NULL, "t",
                            (uint64_t) SD_LOGIND_ROOT_CHECK_INHIBITORS);
        if (r < 0)
                return log_error_errno(r, "Failed to issue reboot request: %s", bus_error_message(&error, r));

        return 0;
}

bool feature_name_valid(const char *c) {

        if (!string_is_safe(c, STRING_FILENAME_PART))
                return false;

        /* Stack allocation is safe, since STRING_FILENAME_PART includes a length check */
        const char *j = strjoina(c, ".feature.d");

        return filename_is_valid(j);
}

bool component_name_valid(const char *c) {
        /* See if the specified string enclosed in the directory prefix+suffix would be a valid file name */

        if (!string_is_safe(c, STRING_FILENAME_PART))
                return false;

        if (endswith(c, ".component")) /* don't allow ambiguity around sysupdate.<foobar>.component.d/ */
                return false;

        /* Stack allocation is safe, since STRING_FILENAME_PART includes a length check */
        const char *j = strjoina("sysupdate.", c, ".component.d");

        return filename_is_valid(j);
}

int sysupdate_config_dirs(RuntimeScope scope, const char *suffix, char ***ret) {
        _cleanup_strv_free_ char **dirs = NULL;
        int r;

        assert(ret);

        /* Returns the directories to search for sysupdate definitions in, in order of decreasing priority,
         * each suffixed with the specified suffix (if any). In system mode these are the usual
         * /etc/, /run/, /usr/local/lib/, /usr/lib/ directories. In user mode these are the XDG config
         * directories ($XDG_CONFIG_HOME/, $XDG_CONFIG_DIRS), the runtime directory ($XDG_RUNTIME_DIR/), and
         * the XDG data directories ($XDG_DATA_HOME/, $XDG_DATA_DIRS). */

        switch (scope) {

        case RUNTIME_SCOPE_SYSTEM:
                dirs = strv_copy(CONF_PATHS_STRV(""));
                if (!dirs)
                        return -ENOMEM;
                break;

        case RUNTIME_SCOPE_USER: {
                _cleanup_strv_free_ char **data_dirs = NULL;
                _cleanup_free_ char *runtime_dir = NULL;

                r = user_search_dirs(/* suffix= */ NULL, &dirs, &data_dirs);
                if (r < 0)
                        return r;

                r = xdg_user_runtime_dir(/* suffix= */ NULL, &runtime_dir);
                if (r < 0 && r != -ENXIO) /* -ENXIO: $XDG_RUNTIME_DIR not set */
                        return r;
                if (runtime_dir) {
                        r = strv_consume(&dirs, TAKE_PTR(runtime_dir));
                        if (r < 0)
                                return r;
                }

                r = strv_extend_strv_consume(&dirs, TAKE_PTR(data_dirs), /* filter_duplicates= */ true);
                if (r < 0)
                        return r;

                r = path_strv_make_absolute_cwd(dirs);
                if (r < 0)
                        return r;
                break;
        }

        default:
                return -EOPNOTSUPP;
        }

        if (!isempty(suffix))
                STRV_FOREACH(d, dirs) {
                        char *j = path_join(*d, suffix);
                        if (!j)
                                return -ENOMEM;

                        free_and_replace(*d, j);
                }

        strv_uniq(dirs);

        *ret = TAKE_PTR(dirs);
        return 0;
}

int sysupdate_persistent_config_dir(RuntimeScope scope, const char *root, const char *suffix, char **ret) {
        _cleanup_free_ char *d = NULL;
        int r;

        assert(ret);

        /* Returns the writable directory where the administrator (or user) places their own definitions and
         * drop-ins, i.e. /etc/ in system mode and $XDG_CONFIG_HOME/ in user mode. --root= is only supported
         * in system mode. */

        switch (scope) {

        case RUNTIME_SCOPE_SYSTEM:
                d = path_join(root, SYSCONF_DIR, suffix);
                if (!d)
                        return -ENOMEM;
                break;

        case RUNTIME_SCOPE_USER:
                if (!empty_or_root(root))
                        return -EOPNOTSUPP;

                r = xdg_user_config_dir(suffix, &d);
                if (r < 0)
                        return r;
                break;

        default:
                return -EOPNOTSUPP;
        }

        *ret = TAKE_PTR(d);
        return 0;
}

int sysupdate_state_dir(RuntimeScope scope, const char *suffix, char **ret) {
        _cleanup_free_ char *j = NULL;
        int r;

        assert(ret);

        /* Returns the directory sysupdate stores its persistent state in (i.e. the install database),
         * i.e. /var/lib/systemd/sysupdate/ in system mode and $XDG_STATE_HOME/systemd/sysupdate/ in user
         * mode. The returned path is not prefixed with any root directory. */

        j = path_join("systemd/sysupdate", suffix);
        if (!j)
                return -ENOMEM;

        switch (scope) {

        case RUNTIME_SCOPE_SYSTEM: {
                char *d = path_join("/var/lib", j);
                if (!d)
                        return -ENOMEM;

                *ret = d;
                return 0;
        }

        case RUNTIME_SCOPE_USER:
                r = sd_path_lookup(SD_PATH_USER_STATE_PRIVATE, j, ret);
                if (r < 0)
                        return r;

                return 0;

        default:
                return -EOPNOTSUPP;
        }
}

static int add_component_name(ConfFile *e, const char *suffix, Set **names) {
        int r;

        assert(e);
        assert(suffix);
        assert(names);

        const char *s = startswith(e->filename, "sysupdate.");
        if (!s)
                return 0;

        const char *a = endswith(s, suffix);
        if (!a)
                return 0;

        if (a == s)
                return 0;

        _cleanup_free_ char *n = strndup(s, a - s);
        if (!n)
                return log_oom();

        if (!component_name_valid(n))
                return 0;

        r = set_ensure_consume(names, &string_hash_ops_free, TAKE_PTR(n));
        if (r < 0 && r != -EEXIST)
                return r;

        return 0;
}

int get_component_list(RuntimeScope scope, const char *root, char ***ret) {
        int r;

        assert(ret);

        _cleanup_strv_free_ char **dirs = NULL;
        r = sysupdate_config_dirs(scope, /* suffix= */ NULL, &dirs);
        if (r < 0)
                return r;

        ConfFile **directories = NULL;
        size_t n_directories = 0;
        CLEANUP_ARRAY(directories, n_directories, conf_file_free_array);

        r = conf_files_list_strv_full(
                        ".d",
                        root,
                        CONF_FILES_DIRECTORY|CONF_FILES_WARN,
                        (const char * const *) dirs,
                        &directories,
                        &n_directories);
        if (r < 0)
                return r;

        /* A component is defined by a sysupdate.<name>.d/ directory or a sysupdate.<name>.component file */
        ConfFile **files = NULL;
        size_t n_files = 0;
        CLEANUP_ARRAY(files, n_files, conf_file_free_array);

        r = conf_files_list_strv_full(
                        ".component",
                        root,
                        CONF_FILES_REGULAR|CONF_FILES_FILTER_MASKED|CONF_FILES_WARN,
                        (const char * const *) dirs,
                        &files,
                        &n_files);
        if (r < 0)
                return r;

        _cleanup_set_free_ Set *names = NULL;

        FOREACH_ARRAY(i, directories, n_directories) {
                r = add_component_name(*i, ".d", &names);
                if (r < 0)
                        return r;
        }

        FOREACH_ARRAY(i, files, n_files) {
                r = add_component_name(*i, ".component", &names);
                if (r < 0)
                        return r;
        }

        _cleanup_strv_free_ char **z = set_to_strv(&names);
        if (!z)
                return -ENOMEM;

        strv_sort(z);

        *ret = TAKE_PTR(z);
        return 0;
}
