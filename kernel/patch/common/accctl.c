/* SPDX-License-Identifier: GPL-2.0-or-later */
/* 
 * Copyright (C) 2023 bmax121. All Rights Reserved.
 */

#include "accctl.h"

#include <pgtable.h>
#include <ksyms.h>
#include <taskext.h>
#include <uapi/scdefs.h>
#include <linux/spinlock.h>
#include <linux/capability.h>
#include <linux/cred.h>
#include <kputils.h>
#include <linux/security.h>
#include <asm/current.h>
#include <linux/pid.h>
#include <linux/sched/task.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <asm/thread_info.h>
#include <uapi/asm-generic/errno.h>
#include <hook.h>
#include <linux/string.h>
#include <security/selinux/include/avc.h>
#include <security/selinux/include/security.h>
#include <predata.h>
#include <linux/slab.h>
#include <avc_compat.h>
#include <sucompat.h>

extern void kp_debug_write(const char *fmt, ...);

char all_allow_sctx[SUPERCALL_SCONTEXT_LEN] = { '\0' };
uint32_t all_allow_sid = SECSID_NULL;

static void su_cred(struct cred *cred, uid_t uid)
{
    *(kernel_cap_t *)((uintptr_t)cred + cred_offset.cap_inheritable_offset) = full_cap;
    *(kernel_cap_t *)((uintptr_t)cred + cred_offset.cap_permitted_offset) = full_cap;
    *(kernel_cap_t *)((uintptr_t)cred + cred_offset.cap_effective_offset) = full_cap;
    *(kernel_cap_t *)((uintptr_t)cred + cred_offset.cap_bset_offset) = full_cap;
    *(kernel_cap_t *)((uintptr_t)cred + cred_offset.cap_ambient_offset) = full_cap;

    *(uid_t *)((uintptr_t)cred + cred_offset.uid_offset) = uid;
    *(uid_t *)((uintptr_t)cred + cred_offset.euid_offset) = uid;
    *(uid_t *)((uintptr_t)cred + cred_offset.fsuid_offset) = uid;
    *(uid_t *)((uintptr_t)cred + cred_offset.suid_offset) = uid;

    *(uid_t *)((uintptr_t)cred + cred_offset.gid_offset) = uid;
    *(uid_t *)((uintptr_t)cred + cred_offset.egid_offset) = uid;
    *(uid_t *)((uintptr_t)cred + cred_offset.fsgid_offset) = uid;
    *(uid_t *)((uintptr_t)cred + cred_offset.sgid_offset) = uid;
}

int set_all_allow_sctx(const char *sctx)
{
    if (!sctx || !sctx[0]) {
        all_allow_sctx[0] = 0;
        all_allow_sid = SECSID_NULL;
        dsb(ish);
        logkfd("clear all allow sconetxt\n");
        return 0;
    }

    int rc = security_secctx_to_secid(sctx, strlen(sctx), &all_allow_sid);
    if (!rc && all_allow_sid != SECSID_NULL) {
        strncpy(all_allow_sctx, sctx, sizeof(all_allow_sctx) - 1);
        all_allow_sctx[sizeof(all_allow_sctx) - 1] = '\0';
        dsb(ish);
        logkfd("set all allow sconetxt: %s, sid: %d\n", all_allow_sctx, all_allow_sid);
    }
    return rc;
}

int commit_kernel_su()
{
    struct cred *new = prepare_kernel_cred(0);
    if (!new) return -ENOMEM;
    set_security_override(new, all_allow_sid);
    return commit_creds(new);
}

int commit_common_su(uid_t to_uid, const char *sctx)
{
    int rc = 0;
    struct task_struct *task = current;
    struct task_ext *ext = kf_task_ext_ensure(task);
    int ext_ok = ext && task_ext_valid(ext);
    logkfi("commit_common_su: task=%llx ext=%llx ok=%d pid=%d\n", (uint64_t)task, (uint64_t)ext, ext_ok,
           ext_ok ? ext->pid : -1);
    if (unlikely(!ext_ok)) {
        logkfe("task_ext ensure failed, pid(maybe dirty): %d\n", ext ? ext->pid : -1);
        rc = -ENOMEM;
        goto out;
    }

    struct cred *new = prepare_creds();
    if (!new) {
        rc = -ENOMEM;
        goto out;
    }

    struct thread_info *thi = current_thread_info();
    thi->flags &= ~(_TIF_SECCOMP);

    if (task_struct_offset.seccomp_offset > 0) {
        struct seccomp *seccomp = (struct seccomp *)((uintptr_t)task + task_struct_offset.seccomp_offset);
        seccomp->mode = SECCOMP_MODE_DISABLED;
        // only be called when the task is exiting, so no barriers
        // todo: WARN_ON(tsk->sighand != NULL);
        // seccomp_filter_release(task);
    }

    ext->sel_allow = 1;
    su_cred(new, to_uid);

    struct group_info *group_info = groups_alloc(0);
    if (group_info) set_groups(new, group_info);

    if (sctx && sctx[0]) {
        ext->sel_allow = !!set_security_override_from_ctx(new, sctx);
    }
    commit_creds(new);

out:
    logkfi("pid: %d, tgid: %d, to_uid: %d, sctx: %s, via_hook: %d\n", ext ? ext->pid : -1, ext ? ext->tgid : -1,
           to_uid, sctx, ext ? ext->sel_allow : 0);
    return rc;
}

/*
 * Remember who asked for root, so the extended profile (capabilities / gid)
 * of that app can be applied later, once the su helper (apd) is done with its
 * own setup. A task that is already root (orig uid 0) must not clobber an
 * earlier record.
 */
static void record_su_origin(uid_t orig_uid)
{
    struct task_ext *ext = kf_task_ext_ensure(current);
    if (!ext || !task_ext_valid(ext)) return;
    if (ext->su_orig_valid && !orig_uid) return;
    ext->su_orig_uid = orig_uid;
    ext->su_orig_valid = 1;
}

static void cap_write(struct cred *cred, int offset, unsigned long long mask)
{
    /* kernel_cap_t is 8 bytes on every layout (u32[2] before 6.3, u64 after), little endian */
    memcpy((void *)((uintptr_t)cred + offset), &mask, sizeof(mask));
}

static void apply_ext_to_cred(struct cred *cred, const struct su_ext_profile *p)
{
    if (p->flags & SU_EXT_FLAG_CAPS) {
        unsigned long long full;
        memcpy(&full, &full_cap, sizeof(full));
        unsigned long long mask = p->caps & full;
        cap_write(cred, cred_offset.cap_inheritable_offset, mask);
        cap_write(cred, cred_offset.cap_permitted_offset, mask);
        cap_write(cred, cred_offset.cap_effective_offset, mask);
        cap_write(cred, cred_offset.cap_bset_offset, mask);
        cap_write(cred, cred_offset.cap_ambient_offset, mask);
    }
    if (p->flags & SU_EXT_FLAG_GROUPS) {
        /* supplementary groups: group_info is opaque here, apd sets them with setgroups() */
        *(uid_t *)((uintptr_t)cred + cred_offset.gid_offset) = p->gid;
        *(uid_t *)((uintptr_t)cred + cred_offset.egid_offset) = p->gid;
        *(uid_t *)((uintptr_t)cred + cred_offset.fsgid_offset) = p->gid;
        *(uid_t *)((uintptr_t)cred + cred_offset.sgid_offset) = p->gid;
    }
}

static int apply_ext_current(const struct su_ext_profile *p)
{
    if (!(p->flags & (SU_EXT_FLAG_CAPS | SU_EXT_FLAG_GROUPS))) return 0;
    struct cred *new = prepare_creds();
    if (!new) return -ENOMEM;
    apply_ext_to_cred(new, p);
    return commit_creds(new);
}

int su_apply_ext_profile_current(void)
{
    struct su_ext_profile p;
    struct task_ext *ext = kf_task_ext_ensure(current);
    if (!ext || !task_ext_valid(ext) || !ext->su_orig_valid) return -ENOENT;
    int rc = su_get_ext_profile(ext->su_orig_uid, &p);
    if (rc) return rc;
    return apply_ext_current(&p);
}

int commit_su_ex(uid_t to_uid, const char *sctx, int enforce_now)
{
    uid_t orig_uid = current_uid();
    struct su_ext_profile ext_profile;
    int has_ext = orig_uid && !su_get_ext_profile(orig_uid, &ext_profile);
    int rc;

    if (has_ext && (ext_profile.flags & SU_EXT_FLAG_SCTX) && ext_profile.scontext[0]) {
        /* per-app SELinux context: must take the common path, the
         * all-allow shortcut below ignores sctx entirely */
        rc = commit_common_su(to_uid, ext_profile.scontext);
    } else if (all_allow_sid != SECSID_NULL && !to_uid) {
        rc = commit_kernel_su();
    } else {
        rc = commit_common_su(to_uid, sctx);
    }
    if (rc) return rc;

    record_su_origin(orig_uid);
    if (has_ext && enforce_now) rc = apply_ext_current(&ext_profile);
    return rc;
}

int commit_su(uid_t to_uid, const char *sctx)
{
    return commit_su_ex(to_uid, sctx, 1);
}

// todo: rcu
int task_su(pid_t pid, uid_t to_uid, const char *sctx)
{
    int rc = 0;
    int scontext_changed = 0;
    struct task_struct *task = find_get_task_by_vpid(pid);
    if (!task) {
        logkfe("no such pid: %d\n", pid);
        return -ESRCH;
    }
    struct task_ext *ext = kf_task_ext_ensure(task);

    if (unlikely(!ext || !task_ext_valid(ext))) {
        logkfe("task_ext ensure failed, pid(maybe dirty): %d\n", ext ? ext->pid : -1);
        rc = -ENOMEM;
        goto out;
    }

    struct thread_info *thi = get_task_thread_info(task);
    thi->flags &= ~(_TIF_SECCOMP);

    if (task_struct_offset.seccomp_offset > 0) {
        struct seccomp *seccomp = (struct seccomp *)((uintptr_t)task + task_struct_offset.seccomp_offset);
        seccomp->mode = SECCOMP_MODE_DISABLED;
        // only be called when the task is exiting, so no barriers
        // todo: WARN_ON(tsk->sighand != NULL);
        // seccomp_filter_release(task);
    }

    struct cred *cred = *(struct cred **)((uintptr_t)task + task_struct_offset.cred_offset);
    su_cred(cred, to_uid);
    if (sctx && sctx[0]) scontext_changed = !set_security_override_from_ctx(cred, sctx);

    struct cred *real_cred = *(struct cred **)((uintptr_t)task + task_struct_offset.real_cred_offset);
    if (cred != real_cred) {
        su_cred(real_cred, to_uid);
        if (sctx && sctx[0]) scontext_changed = scontext_changed && !set_security_override_from_ctx(real_cred, sctx);
    }
    ext->priv_sel_allow = !scontext_changed;

    logkfi("pid: %d, tgid: %d, to_uid: %d, sctx: %s, via_hook: %d\n", ext->pid, ext->tgid, to_uid, sctx,
           ext->priv_sel_allow);
out:
    return rc;
}

static int (*avc_denied_backup)(struct selinux_state *state, void *ssid, void *tsid, void *tclass, void *requested,
                                void *driver, void *xperm, void *flags, struct av_decision *avd) = 0;

static int avc_denied_replace(struct selinux_state *_state, void *_ssid, void *_tsid, void *_tclass, void *_requested,
                              void *_driver, void *_xperm, void *_flags, struct av_decision *_avd)
{
    if (all_allow_sid != SECSID_NULL) {
        u32 ssid = (u32)(u64)_ssid;
        if ((uint64_t)_state <= 0xffffffffL) {
            ssid = (u32)(u64)_state;
        }
        if (ssid == all_allow_sid) {
            goto allow;
        }
    }

    struct task_ext *ext = get_current_task_ext();
    if (unlikely(task_ext_valid(ext) && (ext->sel_allow || ext->priv_sel_allow))) {
        goto allow;
    }

    int rc = avc_denied_backup(_state, _ssid, _tsid, _tclass, _requested, _driver, _xperm, _flags, _avd);
    return rc;

allow:
    struct av_decision *avd = (struct av_decision *)kp_avc_denied_avd(_state, _flags, _avd);
    avd->allowed = 0xffffffff;
    avd->auditallow = 0;
    avd->auditdeny = 0;
    return 0;
}

static int (*slow_avc_audit_backup)(struct selinux_state *_state, void *_ssid, void *_tsid, void *_tclass,
                                    void *_requested, void *_audited, void *_denied, void *_result,
                                    struct common_audit_data *_a) = 0;

static int slow_avc_audit_replace(struct selinux_state *_state, void *_ssid, void *_tsid, void *_tclass,
                                  void *_requested, void *_audited, void *_denied, void *_result,
                                  struct common_audit_data *_a)
{
    if (all_allow_sid != SECSID_NULL) {
        u32 ssid = (u64)_ssid;
        if ((uint64_t)_state <= 0xffffffffL) {
            ssid = (u64)_state;
        }
        if (ssid == all_allow_sid) {
            return 0;
        }
    }

    struct task_ext *ext = get_current_task_ext();
    if (unlikely(task_ext_valid(ext) && (ext->sel_allow || ext->priv_sel_allow))) {
        return 0;
    }

    int rc = slow_avc_audit_backup(_state, _ssid, _tsid, _tclass, _requested, _audited, _denied, _result, _a);
    return rc;
}

int bypass_selinux()
{
    unsigned long avc_denied_addr = patch_config->avc_denied;
    if (avc_denied_addr) {
        hook_err_t err = hook((void *)avc_denied_addr, (void *)avc_denied_replace, (void **)&avc_denied_backup);
        if (err != HOOK_NO_ERR) {
            log_boot("hook avc_denied_addr: %llx, error: %d\n", avc_denied_addr, err);
        }
    }

    unsigned long slow_avc_audit_addr = patch_config->slow_avc_audit;
    if (slow_avc_audit_addr) {
        hook_err_t err =
            hook((void *)slow_avc_audit_addr, (void *)slow_avc_audit_replace, (void **)&slow_avc_audit_backup);
        if (err != HOOK_NO_ERR) {
            log_boot("hook slow_avc_audit: %llx, error: %d\n", slow_avc_audit_addr, err);
        }
    }

    return 0;
}
