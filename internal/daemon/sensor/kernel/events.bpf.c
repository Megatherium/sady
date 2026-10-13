//go:build ignore
// SPDX-License-Identifier: GPL-2.0-only
// Minimal CO-RE field views. Every read is relocated against the host BTF;
// these are NOT kernel structure layouts to be dereferenced directly.
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long s64;
#define SEC(s) __attribute__((section(s), used))
#define INLINE static __attribute__((always_inline)) inline
#define CORE __attribute__((preserve_access_index))
#define READ(dst, src) read_kernel(&(dst), sizeof(dst), __builtin_preserve_access_index(src))
#define UINT(n,v) int (*n)[v]
#define TYPE(n,t) t *n
static void *(*lookup)(void *, const void *) = (void *)1;
static long (*update)(void *, const void *, const void *, u64) = (void *)2;
static long (*delete)(void *, const void *) = (void *)3;
static u64 (*pid_tgid)(void) = (void *)14;
static u64 (*boot_ns)(void) = (void *)125;
static long (*read_kernel)(void *, u32, const void *) = (void *)113;
static void *(*current_task)(void) = (void *)35;
static void *(*reserve)(void *, u64, u64) = (void *)131;
static void (*submit)(void *, u64) = (void *)132;
static void (*discard)(void *, u64) = (void *)133;

struct ns_common { u32 inum; } CORE;
struct mnt_namespace { struct ns_common ns; } CORE;
struct pid_namespace { struct ns_common ns; } CORE;
struct net { struct ns_common ns; } CORE;
struct uts_namespace { struct ns_common ns; } CORE;
struct ipc_namespace { struct ns_common ns; } CORE;
struct cgroup_namespace { struct ns_common ns; } CORE;
struct user_namespace { struct ns_common ns; } CORE;
struct nsproxy {
 struct mnt_namespace *mnt_ns;
 struct pid_namespace *pid_ns_for_children;
 struct net *net_ns; struct uts_namespace *uts_ns;
 struct ipc_namespace *ipc_ns; struct cgroup_namespace *cgroup_ns;
} CORE;
struct cred { struct user_namespace *user_ns; } CORE;
struct upid { int nr; struct pid_namespace *ns; } CORE;
struct pid { u32 level; struct upid numbers[1]; } CORE;
struct kernfs_node { u64 id; } CORE;
struct cgroup { struct kernfs_node *kn; } CORE;
struct css_set { struct cgroup *dfl_cgrp; } CORE;
struct thread_info { u32 status; } CORE;
struct task_struct {
 struct thread_info thread_info;
 int pid, tgid; u64 start_boottime;
 struct task_struct *real_parent, *group_leader;
 struct nsproxy *nsproxy; const struct cred *cred;
 struct pid *thread_pid; struct css_set *cgroups;
} CORE;
struct super_block { u32 s_dev; } CORE;
struct inode { u64 i_ino; struct super_block *i_sb; } CORE;
struct file { struct inode *f_inode; } CORE;
struct pt_regs { u64 cs; } CORE;
struct raw_ctx { u64 args[0]; };
struct sys_exit_ctx { u64 common; s64 id, ret; };

struct event {
 u64 version, kind, boot, start, parent_start, cgroup;
 u64 ns[7]; // mnt, active pid, net, user, uts, ipc, cgroup
 u64 inode, device;
 s64 syscall, ret;
 u32 pid, parent;
};
struct object { u64 inode; u32 device; u32 pad; };
struct pending { s64 syscall; u64 start; };
struct { UINT(type,27); UINT(max_entries,1<<22); TYPE(value,struct event); } events SEC(".maps");
// Per-CPU counters: ring reserve, evidence read, pending-map, unsupported ABI.
struct { UINT(type,6); UINT(max_entries,4); TYPE(key,u32); TYPE(value,u64); } losses SEC(".maps");
struct { UINT(type,1); UINT(max_entries,32768); TYPE(key,u64); TYPE(value,struct pending); } pending_calls SEC(".maps");
struct object_table { UINT(type,1); UINT(max_entries,1024); TYPE(key,struct object); TYPE(value,u32); };
struct object_table initial_objects SEC(".maps");
struct {
 UINT(type,12); UINT(max_entries,1); TYPE(key,u32);
 struct object_table *values[];
} object_sets SEC(".maps")={.values={&initial_objects}};
struct { UINT(type,1); UINT(max_entries,1); TYPE(key,struct object); TYPE(value,u32); } witness_objects SEC(".maps");
struct { UINT(type,1); UINT(max_entries,32); TYPE(key,u32); TYPE(value,u32); } calls SEC(".maps");
const volatile u32 probe_pid = 0;
const volatile s64 probe_syscall = 39; // native x86_64 getpid

INLINE void loss(u32 k) { u64 *v = lookup(&losses,&k); if (v) __sync_fetch_and_add(v,1); }
INLINE int facts(struct event *e, struct task_struct *t) {
 struct nsproxy *np = 0; struct pid *p = 0; struct pid_namespace *pn = 0;
 struct mnt_namespace *mnt = 0; struct net *net = 0; struct uts_namespace *uts = 0;
 struct ipc_namespace *ipc = 0; struct cgroup_namespace *cg = 0;
 const struct cred *cr = 0; struct user_namespace *usr = 0;
 struct css_set *cs = 0; struct cgroup *cgrp = 0; struct kernfs_node *kn = 0;
 u32 level = 0, id = 0;
 if (READ(e->pid,&t->pid) || READ(e->start,&t->start_boottime) ||
 READ(np,&t->nsproxy) || !np || READ(p,&t->thread_pid) || !p ||
 READ(level,&p->level) || level>32) return -1;
 // numbers[level] is the active PID namespace, not pid_ns_for_children.
 if (READ(pn,&p->numbers[level].ns) || !pn || READ(id,&pn->ns.inum)) return -1;
 e->ns[1]=id;
 if (READ(mnt,&np->mnt_ns) || !mnt || READ(id,&mnt->ns.inum)) return -1; e->ns[0]=id;
 if (READ(net,&np->net_ns) || !net || READ(id,&net->ns.inum)) return -1; e->ns[2]=id;
 if (READ(cr,&t->cred) || !cr || READ(usr,&cr->user_ns) || !usr || READ(id,&usr->ns.inum)) return -1; e->ns[3]=id;
 if (READ(uts,&np->uts_ns) || !uts || READ(id,&uts->ns.inum)) return -1; e->ns[4]=id;
 if (READ(ipc,&np->ipc_ns) || !ipc || READ(id,&ipc->ns.inum)) return -1; e->ns[5]=id;
 if (READ(cg,&np->cgroup_ns) || !cg || READ(id,&cg->ns.inum)) return -1; e->ns[6]=id;
 if (READ(cs,&t->cgroups) || !cs || READ(cgrp,&cs->dfl_cgrp) || !cgrp ||
 READ(kn,&cgrp->kn) || !kn || READ(e->cgroup,&kn->id)) return -1;
 return 0;
}
INLINE struct event *begin(u64 kind, struct task_struct *task) {
 struct event *e=reserve(&events,sizeof(*e),0);
 if (!e) { loss(0); return 0; }
 __builtin_memset(e,0,sizeof(*e));
 e->version=1; e->kind=kind; e->boot=boot_ns();
 if (facts(e,task)) { loss(1); discard(e,0); return 0; }
 return e;
}
SEC("raw_tracepoint/sched_process_fork")
int on_fork(struct raw_ctx *ctx) {
 struct task_struct *p=0, *c=(void *)ctx->args[1];
 u32 child_pid=0, child_tgid=0;
 if (READ(child_pid,&c->pid) || READ(child_tgid,&c->tgid)) { loss(1); return 0; }
 // proc's PPID is the parent thread GROUP ID. CLONE_THREAD children have
 // another proc PPID relationship and are not process-birth observations.
 if (child_pid!=child_tgid) return 0;
 struct task_struct *leader=0;
 // CLONE_PARENT can differ from the caller in ctx->args[0]. Report the
 // child's actual proc PPID relationship, never infer an actor from it.
 if (READ(p,&c->real_parent) || !p || READ(leader,&p->group_leader) || !leader) { loss(1); return 0; }
 struct event *e=begin(1,c); if (!e) return 0;
 if (READ(e->parent,&p->tgid) || READ(e->parent_start,&leader->start_boottime)) { loss(1); discard(e,0); return 0; }
 submit(e,0); return 0;
}
SEC("raw_tracepoint/sched_process_exec")
int on_exec(struct raw_ctx *ctx) {
 struct event *e=begin(2,(void *)ctx->args[0]); if (e) submit(e,0); return 0;
}
SEC("raw_tracepoint/sched_process_exit")
int on_exit(struct raw_ctx *ctx) {
 // Capture complete facts at the early exit tracepoint when possible. A
 // late/unreadable exit may have no nsproxy: retain only its incarnation.
 struct task_struct *t=(void *)ctx->args[0]; u64 key=pid_tgid(); delete(&pending_calls,&key);
 struct event *e=reserve(&events,sizeof(*e),0); if (!e) { loss(0); return 0; }
 __builtin_memset(e,0,sizeof(*e)); e->version=1; e->kind=3; e->boot=boot_ns();
 if (facts(e,t)) {
  __builtin_memset(e->ns,0,sizeof(e->ns)); e->cgroup=0;
  if (READ(e->pid,&t->pid) || READ(e->start,&t->start_boottime)) { loss(1); discard(e,0); return 0; }
 }
 submit(e,0); return 0;
}
SEC("raw_tracepoint/sys_enter")
int on_enter(struct raw_ctx *ctx) {
 u64 key=pid_tgid(), cs=0; s64 nr=(s64)ctx->args[1]; u32 id=(u32)nr;
 u32 status=0; struct task_struct *t=current_task();
 struct pt_regs *regs=(void *)ctx->args[0];
 // Never interpret ia32/x32 syscall numbers as native x86_64 operations.
 // TS_COMPAT also covers int $0x80 from a 64-bit code segment.
 if (READ(cs,&regs->cs) || READ(status,&t->thread_info.status)) { loss(1); return 0; }
 if ((status&0x0002) || (cs&0xffff)!=0x33 || (nr&0x40000000)) { loss(3); return 0; }
 if (!lookup(&calls,&id) && !(nr==probe_syscall && (key>>32)==probe_pid)) return 0;
 struct pending p={.syscall=nr};
 if (READ(p.start,&t->start_boottime)) { loss(1); return 0; }
 if (update(&pending_calls,&key,&p,0)) loss(2);
 return 0;
}
SEC("tracepoint/raw_syscalls/sys_exit")
int on_return(struct sys_exit_ctx *ctx) {
 u64 key=pid_tgid(); struct pending *p=lookup(&pending_calls,&key);
 if (!p) return 0;
 struct pending copy=*p; delete(&pending_calls,&key);
 struct event *e=begin(4,current_task()); if (!e) return 0;
 if (copy.start!=e->start) { loss(1); discard(e,0); return 0; }
 e->syscall=copy.syscall; e->ret=ctx->ret; submit(e,0); return 0;
}
SEC("fentry/security_file_open")
int on_open(u64 *ctx) {
 struct file *f=(void *)ctx[0]; struct inode *i=0; struct super_block *sb=0;
 struct object k={};
 if (READ(i,&f->f_inode) || !i || READ(k.inode,&i->i_ino) ||
 READ(sb,&i->i_sb) || !sb || READ(k.device,&sb->s_dev)) { loss(1); return 0; }
 u32 zero=0; void *objects=lookup(&object_sets,&zero);
 if ((!objects || !lookup(objects,&k)) && !lookup(&witness_objects,&k)) return 0;
 struct event *e=begin(5,current_task()); if (!e) return 0;
 e->inode=k.inode; e->device=k.device;
 // Security hook entry proves an attempt on this inode, not successful open.
 submit(e,0); return 0;
}
// The return hook proves completion after security and filesystem open checks.
// This path covers existing regular canaries; entry-only attempts stay kind 5.
SEC("fexit/vfs_open")
int on_open_done(u64 *ctx) {
 if ((s64)ctx[2]!=0) return 0;
 struct file *f=(void *)ctx[1]; struct inode *i=0; struct super_block *sb=0;
 struct object k={};
 if (READ(i,&f->f_inode) || !i || READ(k.inode,&i->i_ino) ||
 READ(sb,&i->i_sb) || !sb || READ(k.device,&sb->s_dev)) { loss(1); return 0; }
 u32 zero=0; void *objects=lookup(&object_sets,&zero);
 if ((!objects || !lookup(objects,&k)) && !lookup(&witness_objects,&k)) return 0;
 struct event *e=begin(6,current_task()); if (!e) return 0;
 e->inode=k.inode; e->device=k.device; submit(e,0); return 0;
}
char LICENSE[] SEC("license")="GPL";
