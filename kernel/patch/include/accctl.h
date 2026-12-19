/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 */

#ifndef _KP_ACCCTL_H_
#define _KP_ACCCTL_H_

#include <ktypes.h>
#include <linux/cred.h>
#include <linux/spinlock.h>
#include <linux/sched.h>
#include <uapi/scdefs.h>
#include <pgtable.h>
#include <taskext.h>
#include <asm/current.h>

extern char all_allow_sctx[SUPERCALL_SCONTEXT_LEN];
extern uint32_t all_allow_sid;

int set_all_allow_sctx(const char *sctx);
int commit_kernel_su();
int commit_common_su(uid_t to_uid, const char *sctx);
int commit_su(uid_t uid, const char *sctx);
/// enforce_now == 0: leave full caps so the su helper (apd) can finish its setup,
/// it must then call su_apply_ext_profile_current() before exec'ing the shell
int commit_su_ex(uid_t uid, const char *sctx, int enforce_now);
int su_apply_ext_profile_current(void);
int task_su(pid_t pid, uid_t to_uid, const char *sctx);

/**
 * @brief Whether to make the current task bypass all selinux permission checks.
 * 
 * @param task 
 * @param val 
 */
static inline void set_priv_sel_allow(struct task_struct *task, bool val)
{
    struct task_ext *ext = kf_task_ext_ensure(task);
    if (!ext) return;
    ext->priv_sel_allow = val;
    dsb(ish);
}

#endif