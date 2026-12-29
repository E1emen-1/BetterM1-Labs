#include "module_abi.h"
#include "tusb.h"
#include "device/dcd.h"
#include "../board/board.h"
#include "../dcd/dcd_m1.h"

#ifndef CDC_PHYSICAL_RUN_MS
#define CDC_PHYSICAL_RUN_MS 120000u
#endif

static uint8_t pending[512];
static uint32_t next, end;

static void reset_pending(void)
{
    next = end = 0;
}

void tud_event_hook_cb(uint8_t rhport, uint32_t eventid, bool in_isr)
{
    (void)rhport;
    (void)in_isr; /* The physical DCD emits events only from the poll context. */
    if (eventid == DCD_EVENT_BUS_RESET || eventid == DCD_EVENT_UNPLUGGED)
        reset_pending();
}

void tud_umount_cb(void)
{
    reset_pending();
}

void tud_cdc_line_state_cb(uint8_t itf, bool dtr, bool rts)
{
    (void)rts;
    if (itf == 0 && !dtr) {
        reset_pending();
        tud_cdc_read_flush();
        (void)tud_cdc_write_clear();
    }
}

static void echo_step(void)
{
    if (!tud_cdc_connected()) return;

    if (next == end) {
        next = 0;
        end = tud_cdc_read(pending, sizeof pending);
    }
    if (next != end) next += tud_cdc_write(pending + next, end - next);
    /* Retry even on an idle step: a previous flush may have found IN busy. */
    (void)tud_cdc_write_flush();
}

/* AAPCS: the loader supplies r0 and an 8-byte-aligned stack; the ELF loader
 * initializes .data/.bss. No logging API is needed by this module. */
__attribute__((section(".text.module_entry")))
int32_t module_entry(const struct yl_api *api)
{
    (void)api;
    if (!board_prepare()) return -1;

    const tusb_rhport_init_t usb = {TUSB_ROLE_DEVICE, TUSB_SPEED_HIGH};
    int32_t rc = -2;
    reset_pending();

    if (tusb_init(0, &usb)) {
        const uint32_t start = tusb_time_millis_api();
        rc = 0;
        while ((uint32_t)(tusb_time_millis_api() - start) < CDC_PHYSICAL_RUN_MS) {
            if (!board_clock_ok() || !dcd_m1_poll()) {
                rc = -3;
                break;
            }
            tud_task_ext(0, false);
            echo_step();
        }
    }

    /* Retain all ELF memory if the controller cannot be safely stopped. */
    if (!dcd_m1_quiesce()) for (;;) { }
    if (tud_inited() && !tusb_deinit(0) && rc == 0) rc = -4;
    board_finish();
    return rc;
}
