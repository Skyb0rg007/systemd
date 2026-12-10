/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include <stdbool.h>

#include "forward.h"

int reboot_now(void);

#define SD_SYSUPDATE_OFFLINE   (UINT64_C(1) << 0)
#define SD_SYSUPDATE_FLAGS_ALL (SD_SYSUPDATE_OFFLINE)

bool feature_name_valid(const char *c);

bool component_name_valid(const char *c);
int get_component_list(RuntimeScope scope, const char *root, char ***ret);

int sysupdate_config_dirs(RuntimeScope scope, const char *suffix, char ***ret);
int sysupdate_persistent_config_dir(RuntimeScope scope, const char *root, const char *suffix, char **ret);
int sysupdate_state_dir(RuntimeScope scope, const char *suffix, char **ret);
