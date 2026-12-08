/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Burst-Oriented Response Enhancer (BORE) 7.0.0 policy helpers for scx_eevdf.
 *
 * Mirrors kernel/sched/bore.c from Masahito Suzuki's BORE 7.0.0 patchset:
 * tracks each task's continuous execution burst time, maps it through a
 * logarithmic fixed-point penalty to a 0..39 dynamic priority offset
 * (bore_score), smooths burst history on sleep/yield, awards bounded sleep
 * credit on wakeup, and approximates fork/thread-group burst inheritance in
 * O(1) via an LRU hash aggregate instead of walking kernel task lists.
 */
#pragma once

#include "eevdf.bpf.h"

#define BORE_MAX_BURST_PENALTY	((40U << 8) - 1)
#define BORE_MAX_ANCESTOR_DEPTH	8

/*
 * Floor on the weight used to stretch deadlines and lag bounds under BORE.
 *
 * Vanilla scx_eevdf uses MIN_DL_WEIGHT = 256 (nice +6) to keep nice +19 tasks
 * from stretching deadlines past ops.timeout_ms (5s). BORE pushes CPU hogs
 * down toward nice +19 (weight 15); flooring at 64 (nice +12, 16x stretch)
 * preserves strong deadline separation against interactive wakees while
 * keeping deep queues safely inside the watchdog window.
 */
#define BORE_MIN_DL_WEIGHT	(NICE_0_WEIGHT / 16)

enum bore_agg_kind {
	BORE_AGG_GROUP = 0,
	BORE_AGG_SUBTREE = 1,
};

/*
 * A bucket is keyed by the pid and the start_time of the task it belongs to.
 * A pid alone can be recycled while tasks registered under it live on, an
 * orphan reparented after its parent exited, and the new owner of the pid
 * would then inherit and feed a bucket of unrelated penalties.
 */
struct bore_agg_key {
	u32 pid;
	u32 kind;
	u64 start;
};

struct bore_agg {
	s64 penalty_sum;
	s32 count;
	s32 direct_children;
	u32 cached_penalty;
	u64 cached_ts;
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__type(key, struct bore_agg_key);
	__type(value, struct bore_agg);
	__uint(max_entries, 1);
} bore_agg_map SEC(".maps");

static __always_inline u8 bore_score(const task_ctx_t *tctx)
{
	return (u8)(tctx->bore.penalty >> 8);
}

static __always_inline u32 bore_clz64(u64 v)
{
	u32 n = 0;

	if (v <= 0x00000000FFFFFFFFULL) {
		n += 32;
		v <<= 32;
	}
	if (v <= 0x0000FFFFFFFFFFFFULL) {
		n += 16;
		v <<= 16;
	}
	if (v <= 0x00FFFFFFFFFFFFFFULL) {
		n += 8;
		v <<= 8;
	}
	if (v <= 0x0FFFFFFFFFFFFFFFULL) {
		n += 4;
		v <<= 4;
	}
	if (v <= 0x3FFFFFFFFFFFFFFFULL) {
		n += 2;
		v <<= 2;
	}
	if (v <= 0x7FFFFFFFFFFFFFFFULL)
		n += 1;

	return n;
}

static __always_inline u32 log2p1_u64_u32fp(u64 v, u8 fp)
{
	u32 clz, exponent, mantissa;

	if (unlikely(!v))
		return 0;
	clz = bore_clz64(v);
	exponent = 64 - clz;
	mantissa = (u32)(((v << clz) << 1) >> (64 - fp));
	return (exponent << fp) | mantissa;
}

static __always_inline u32 bore_calc_penalty(u64 burst_time)
{
	u32 greed = log2p1_u64_u32fp(burst_time, 8);
	u32 tolerance = bore_penalty_offset << 8;
	s32 diff = (s32)(greed - tolerance);
	u32 penalty = diff > 0 ? (u32)diff : 0;
	u32 scaled = (penalty * bore_penalty_scale) >> 10;

	return scaled > BORE_MAX_BURST_PENALTY ? BORE_MAX_BURST_PENALTY : scaled;
}

static __always_inline u32 bore_binary_smooth(u32 new_pen, u32 old_pen)
{
	u32 shift;

	if (new_pen <= old_pen)
		return new_pen;
	shift = bore_smoothness & 3;
	return old_pen + (((new_pen - old_pen) + (1U << shift) - 1) >> shift);
}

static __always_inline void bore_note_sleep(task_ctx_t *tctx, u64 now)
{
	if (!bore_enabled || !bore_credit_cap_ns)
		return;
	tctx->bore.credit_sleep = now;
}

static __always_inline u64 bore_credit_ns(task_ctx_t *tctx, u64 now)
{
	u64 cap = bore_credit_cap_ns;
	u64 sleep_at;
	s64 slept;

	if (!bore_enabled || !cap)
		return 0;
	sleep_at = tctx->bore.credit_sleep;
	if (!sleep_at)
		return 0;
	slept = (s64)(now - sleep_at);
	if (slept <= 0)
		return 0;
	tctx->bore.credit_sleep = 0;
	return (u64)slept < cap ? (u64)slept : cap;
}

/*
 * Return whether RUN_TO_PARITY slice protection applies to @pk's running task.
 *
 * Under BORE 7.0.0:
 *  - protect_slice_lv == 0 disables slice protection outright.
 *  - A running task marked futex_waiting never holds slice protection.
 *  - protect_slice_lv 1..3 enables slice protection (with 1 and 2 also
 *    allowing heavier wakees to bypass it via do_preempt_weight).
 */
static __always_inline bool bore_protect_enabled(const pack_t *pk)
{
	if (no_run_to_parity)
		return false;
	if (!bore_enabled)
		return true;
	if (!bore_protect_slice_lv || READ_ONCE(pk->curr_futex_waiting))
		return false;
	return true;
}

static void bore_agg_add(u32 pid, u64 start, u32 kind, s64 delta_pen,
			 s32 delta_cnt, s32 delta_direct)
{
	struct bore_agg_key key = {
		.pid = pid,
		.kind = kind,
		.start = start,
	};
	struct bore_agg *agg;

	if (!bore_enabled || !pid)
		return;

	agg = bpf_map_lookup_elem(&bore_agg_map, &key);
	if (!agg) {
		struct bore_agg init = {
			.penalty_sum = delta_pen > 0 ? delta_pen : 0,
			.count = delta_cnt > 0 ? delta_cnt : 0,
			.direct_children = delta_direct > 0 ? delta_direct : 0,
			.cached_penalty = 0,
			.cached_ts = 0,
		};

		if (delta_cnt <= 0 && delta_direct <= 0)
			return;
		if (!bpf_map_update_elem(&bore_agg_map, &key, &init, BPF_NOEXIST))
			return;
		agg = bpf_map_lookup_elem(&bore_agg_map, &key);
		if (!agg)
			return;
	}

	/*
	 * Entries are never deleted, even once they drop to zero. LRU_HASH
	 * elements are preallocated and a deleted one goes back on the
	 * freelist at once, without an RCU grace period, so another CPU still
	 * holding the pointer from its lookup would add into whatever key
	 * reuses the slot. An empty entry costs nothing and is the first
	 * thing LRU eviction reclaims.
	 */
	if (delta_pen)
		__sync_fetch_and_add(&agg->penalty_sum, delta_pen);
	if (delta_cnt)
		__sync_fetch_and_add(&agg->count, delta_cnt);
	if (delta_direct)
		__sync_fetch_and_add(&agg->direct_children, delta_direct);
}

static u32 bore_agg_direct_children(u32 pid, u64 start)
{
	struct bore_agg_key key = {
		.pid = pid,
		.kind = BORE_AGG_SUBTREE,
		.start = start,
	};
	struct bore_agg *agg;
	s32 direct;

	if (!pid)
		return 0;
	agg = bpf_map_lookup_elem(&bore_agg_map, &key);
	if (!agg)
		return 0;
	direct = READ_ONCE(agg->direct_children);
	return direct > 0 ? (u32)direct : 0;
}

static u32 bore_agg_query(u32 pid, u64 start, u32 kind, u32 self_pen, u64 now)
{
	struct bore_agg_key key = {
		.pid = pid,
		.kind = kind,
		.start = start,
	};
	struct bore_agg *agg;
	u64 ts;
	s64 sum;
	s32 cnt;
	u32 avg = 0, res;

	if (!pid)
		return self_pen;
	agg = bpf_map_lookup_elem(&bore_agg_map, &key);
	if (!agg)
		return self_pen;

	cnt = READ_ONCE(agg->count);
	sum = READ_ONCE(agg->penalty_sum);
	ts = READ_ONCE(agg->cached_ts);
	if (ts && now >= ts && now - ts <= bore_cache_lifetime_ns) {
		u32 cached = READ_ONCE(agg->cached_penalty);

		/*
		 * Do not serve a stale zero cached before active children
		 * accrued their first burst penalty.
		 */
		if (cached || sum <= 0)
			return cached;
	}

	if (cnt > 0 && sum > 0)
		avg = (u32)((u64)sum / (u32)cnt);
	res = avg > self_pen ? avg : self_pen;
	if (res > BORE_MAX_BURST_PENALTY)
		res = BORE_MAX_BURST_PENALTY;
	WRITE_ONCE(agg->cached_penalty, res);
	WRITE_ONCE(agg->cached_ts, now);
	return res;
}

static void bore_sync_agg(task_ctx_t *tctx, u16 new_pen, bool force)
{
	u16 old_pen;
	s64 delta;

	if (!bore_enabled || !tctx->bore.agg_joined)
		return;
	old_pen = tctx->bore.reported_pen;
	if (!force && (new_pen >> 8) == (old_pen >> 8))
		return;
	delta = (s64)new_pen - (s64)old_pen;
	if (!delta)
		return;
	tctx->bore.reported_pen = new_pen;
	bore_agg_add(tctx->bore.tgid, tctx->bore.tgid_start, BORE_AGG_GROUP,
		     delta, 0, 0);
	if (tctx->bore.subtree_joined)
		bore_agg_add(tctx->bore.hub_pid, tctx->bore.hub_start,
			     BORE_AGG_SUBTREE, delta, 0, 0);
}

static void bore_reset_fields(task_ctx_t *tctx)
{
	/*
	 * Explicit WRITE_ONCE stores prevent LLVM from folding adjacent zero
	 * writes into an arena memset, which the BPF verifier rejects.
	 */
	WRITE_ONCE(tctx->bore.burst_time, 0);
	WRITE_ONCE(tctx->bore.credit_sleep, 0);
	WRITE_ONCE(tctx->bore.wake_credit, 0);
	WRITE_ONCE(tctx->bore.dl_vend, 0);
	WRITE_ONCE(tctx->bore.prev_penalty, 0);
	WRITE_ONCE(tctx->bore.curr_penalty, 0);
	WRITE_ONCE(tctx->bore.penalty, 0);
	WRITE_ONCE(tctx->bore.stop_update, false);
	WRITE_ONCE(tctx->bore.futex_waiting, false);
	WRITE_ONCE(tctx->bore.wake_place, false);
}

static void bore_reset_task(task_ctx_t *tctx)
{
	if (!bore_enabled)
		return;
	bore_reset_fields(tctx);
	bore_sync_agg(tctx, 0, true);
}

static __always_inline bool bore_hub_is_parent(const task_ctx_t *tctx)
{
	return tctx->bore.hub_pid == tctx->bore.parent_pid &&
	       tctx->bore.hub_start == tctx->bore.parent_start;
}

static void bore_agg_join(const struct task_struct *p, task_ctx_t *tctx)
{
	s64 pen;
	u32 p_pid;

	if (!bore_enabled || tctx->bore.agg_joined)
		return;
	if ((p->flags & PF_KTHREAD) || p->policy == SCHED_IDLE)
		return;

	p_pid = BPF_CORE_READ(p, pid);
	if (!tctx->bore.tgid) {
		tctx->bore.tgid = BPF_CORE_READ(p, tgid);
		tctx->bore.tgid_start = BPF_CORE_READ(p, group_leader, start_time);
	}
	if (!tctx->bore.parent_pid) {
		tctx->bore.parent_pid = BPF_CORE_READ(p, real_parent, pid);
		tctx->bore.parent_start = BPF_CORE_READ(p, real_parent, start_time);
	}
	if (!tctx->bore.hub_pid) {
		tctx->bore.hub_pid = tctx->bore.parent_pid;
		tctx->bore.hub_start = tctx->bore.parent_start;
	}

	tctx->bore.reported_pen = tctx->bore.penalty;
	tctx->bore.agg_joined = true;
	pen = (s64)tctx->bore.reported_pen;
	bore_agg_add(tctx->bore.tgid, tctx->bore.tgid_start, BORE_AGG_GROUP,
		     pen, 1, 0);
	if (p_pid == tctx->bore.tgid) {
		tctx->bore.subtree_joined = true;
		if (bore_hub_is_parent(tctx)) {
			bore_agg_add(tctx->bore.hub_pid, tctx->bore.hub_start,
				     BORE_AGG_SUBTREE, pen, 1, 1);
		} else {
			bore_agg_add(tctx->bore.parent_pid, tctx->bore.parent_start,
				     BORE_AGG_SUBTREE, 0, 0, 1);
			bore_agg_add(tctx->bore.hub_pid, tctx->bore.hub_start,
				     BORE_AGG_SUBTREE, pen, 1, 0);
		}
	}
}

static void bore_agg_leave(task_ctx_t *tctx)
{
	s64 pen;

	if (!bore_enabled || !tctx->bore.agg_joined)
		return;
	tctx->bore.agg_joined = false;
	pen = -(s64)tctx->bore.reported_pen;
	bore_agg_add(tctx->bore.tgid, tctx->bore.tgid_start, BORE_AGG_GROUP,
		     pen, -1, 0);
	if (tctx->bore.subtree_joined) {
		tctx->bore.subtree_joined = false;
		if (bore_hub_is_parent(tctx)) {
			bore_agg_add(tctx->bore.hub_pid, tctx->bore.hub_start,
				     BORE_AGG_SUBTREE, pen, -1, -1);
		} else {
			bore_agg_add(tctx->bore.parent_pid, tctx->bore.parent_start,
				     BORE_AGG_SUBTREE, 0, 0, -1);
			bore_agg_add(tctx->bore.hub_pid, tctx->bore.hub_start,
				     BORE_AGG_SUBTREE, pen, -1, 0);
		}
	}
	tctx->bore.reported_pen = 0;
}

static void bore_init_task(const struct task_struct *p, task_ctx_t *tctx,
			   bool fork)
{
	u32 p_tgid, parent_pid = 0, hub_pid = 0;
	u64 parent_start = 0, hub_start = 0;
	u32 inherited = 0;

	bore_reset_fields(tctx);
	WRITE_ONCE(tctx->bore.tgid, 0);
	WRITE_ONCE(tctx->bore.parent_pid, 0);
	WRITE_ONCE(tctx->bore.hub_pid, 0);
	WRITE_ONCE(tctx->bore.tgid_start, 0);
	WRITE_ONCE(tctx->bore.parent_start, 0);
	WRITE_ONCE(tctx->bore.hub_start, 0);
	WRITE_ONCE(tctx->bore.reported_pen, 0);
	WRITE_ONCE(tctx->bore.agg_joined, false);
	WRITE_ONCE(tctx->bore.subtree_joined, false);
	WRITE_ONCE(tctx->bore.enabled_once, false);

	if (!bore_enabled)
		return;
	if (p->flags & PF_KTHREAD)
		return;

	p_tgid = BPF_CORE_READ(p, tgid);

	if (!fork) {
		parent_pid = BPF_CORE_READ(p, real_parent, pid);
		parent_start = BPF_CORE_READ(p, real_parent, start_time);
		hub_pid = parent_pid;
		hub_start = parent_start;
	} else {
		struct task_struct *parent = bpf_get_current_task_btf();
		task_ctx_t *parent_tctx = try_lookup_task_ctx(parent);
		u32 parent_tgid = BPF_CORE_READ(parent, tgid);
		u32 parent_pen = parent_tctx ?
				 READ_ONCE(parent_tctx->bore.penalty) : 0;
		u64 now = bpf_ktime_get_ns();

		parent_pid = BPF_CORE_READ(parent, pid);
		parent_start = BPF_CORE_READ(parent, start_time);
		hub_pid = parent_pid;
		hub_start = parent_start;

		if (p_tgid == parent_tgid) {
			inherited = bore_agg_query(parent_tgid,
					BPF_CORE_READ(parent, group_leader, start_time),
					BORE_AGG_GROUP, parent_pen, now);
		} else if (bore_inherit_type == 1) {
			inherited = bore_agg_query(parent_pid, parent_start,
						   BORE_AGG_SUBTREE, parent_pen,
						   now);
		} else if (bore_inherit_type == 2) {
			struct task_struct *anc = parent;
			const void *parent_pgrp =
				BPF_CORE_READ(parent, signal, pids[PIDTYPE_PGID]);
			u32 sole_child = 0, self_pen;
			int i;

			for (i = 0; i < BORE_MAX_ANCESTOR_DEPTH; i++) {
				struct task_struct *next;
				const void *next_pgrp;
				u32 next_pid;

				if (bore_agg_direct_children(hub_pid, hub_start) >
				    sole_child)
					break;
				next = BPF_CORE_READ(anc, real_parent);
				if (!next || next == anc)
					break;
				next_pid = BPF_CORE_READ(next, pid);
				if (next_pid <= 1)
					break;
				/*
				 * Stay within the same process group so single-
				 * child wrappers (e.g. make -> sh -> cc1) never
				 * walk out into interactive shells or systemd.
				 */
				next_pgrp = BPF_CORE_READ(next, signal,
							  pids[PIDTYPE_PGID]);
				if (parent_pgrp && next_pgrp &&
				    next_pgrp != parent_pgrp)
					break;
				anc = next;
				hub_pid = next_pid;
				hub_start = BPF_CORE_READ(next, start_time);
				sole_child = 1;
			}

			if (hub_pid == parent_pid) {
				self_pen = parent_pen;
			} else {
				u64 hub_ptr = BPF_CORE_READ(anc, scx.dsq_vtime);
				task_ctx_t *hub_tctx = (task_ctx_t *)hub_ptr;

				self_pen = hub_tctx ?
					   READ_ONCE(hub_tctx->bore.penalty) : 0;
				if (self_pen > BORE_MAX_BURST_PENALTY)
					self_pen = BORE_MAX_BURST_PENALTY;
			}
			inherited = bore_agg_query(hub_pid, hub_start,
						   BORE_AGG_SUBTREE, self_pen,
						   now);
		}

		if (inherited > BORE_MAX_BURST_PENALTY)
			inherited = BORE_MAX_BURST_PENALTY;
		tctx->bore.prev_penalty = (u16)inherited;
		tctx->bore.penalty = (u16)inherited;
	}

	tctx->bore.tgid = p_tgid;
	tctx->bore.tgid_start = BPF_CORE_READ(p, group_leader, start_time);
	tctx->bore.parent_pid = parent_pid;
	tctx->bore.parent_start = parent_start;
	tctx->bore.hub_pid = hub_pid;
	tctx->bore.hub_start = hub_start;
}
