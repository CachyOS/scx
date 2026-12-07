/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Optional BORE 7.0.0 futex_do_wait() hooks.
 *
 * BORE marks tasks sleeping in futex_do_wait() so they receive a zero vslice
 * on wakeup and do not hold RUN_TO_PARITY slice protection while contending
 * on a futex. Loaded and attached only when --bore is enabled and the kernel
 * exposes futex_do_wait in BTF.
 */
#include "eevdf.bpf.h"
#include "bore.bpf.h"

static __always_inline void bore_set_futex_waiting(bool waiting)
{
	struct task_struct *p = bpf_get_current_task_btf();
	task_ctx_t *tctx;
	pack_t *pk;

	TOUCH_ARENA();
	tctx = try_lookup_task_ctx(p);
	if (!tctx)
		return;
	WRITE_ONCE(tctx->bore.futex_waiting, waiting);
	pk = READ_ONCE(tctx->se.vpack);
	if (pk && READ_ONCE(pk->curr_se) == &tctx->se)
		WRITE_ONCE(pk->curr_futex_waiting, waiting);
}

SEC("?fentry/futex_do_wait")
int BPF_PROG(eevdf_futex_do_wait_enter)
{
	bore_set_futex_waiting(true);
	return 0;
}

SEC("?fexit/futex_do_wait")
int BPF_PROG(eevdf_futex_do_wait_exit)
{
	bore_set_futex_waiting(false);
	return 0;
}
