#![no_std]
#![no_main]

use aya_ebpf::{bindings::xdp_action, bpf_printk, macros::xdp, programs::XdpContext};
use aya_ebpf::cty::c_void;
// use aya_log_ebpf::info;

#[repr(C)]
struct BlankSlate {
    v: u32,
}

#[repr(C)]
struct EbpfVoid {
    _data: (),
    _marker: core::marker::PhantomData<(*mut u8, core::marker::PhantomPinned)>,
}

unsafe extern "C" {
    fn bpf_obj_new_impl(local_type_id__k: u64, meta__ign: *mut c_void) -> *mut c_void;
    fn bpf_obj_drop_impl(p__alloc: *mut c_void, meta__ign: *mut c_void);
}

mod _hack {
    use crate::EbpfVoid;

    #[unsafe(export_name = "1_bpf-linker_hack")]
    extern "C" fn void_star_func() -> *mut EbpfVoid { unsafe { core::hint::unreachable_unchecked() }}

    #[unsafe(export_name = "0_bpf-linker_hack-bpf_obj_new_impl")]
    extern "C" fn bpf_obj_new_impl(_: u64, _: *mut EbpfVoid) -> *mut EbpfVoid { unsafe { core::hint::unreachable_unchecked() } }

    #[allow(unused_variables, non_snake_case)]
    #[unsafe(export_name = "0_bpf-linker_hack-bpf_obj_drop_impl")]
    extern "C" fn bpf_obj_drop_impl(p__alloc: *mut EbpfVoid, meta__ign: *mut EbpfVoid) { unsafe { core::hint::unreachable_unchecked() } }
}

#[xdp]
pub fn xdp_test(ctx: XdpContext) -> u32 {
    match try_xdp_test(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

fn try_xdp_test(ctx: XdpContext) -> Result<u32, u32> {
    let obj = unsafe { bpf_obj_new_impl(2, core::ptr::null_mut()) };
    if obj.is_null() {
        // info!(&ctx, "PKT: {}, ALLOC: FAIL", ctx.pid());
        return Ok(xdp_action::XDP_PASS);
    }
    let obj_cast: *mut BlankSlate = obj.cast();
    unsafe { (*obj_cast).v = 1; }
    // info!(&ctx, "PKT: {}, ALLOC: {} ({})", ctx.pid(), obj.addr(), unsafe { (*obj_cast).v });
    unsafe { bpf_obj_drop_impl(obj, core::ptr::null_mut()) };
    // info!(&ctx, "received packet");
    unsafe { bpf_printk!(b"received packet\n") };

    Ok(xdp_action::XDP_PASS)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
