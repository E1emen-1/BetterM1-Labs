/* Included by gate.c only. Keep plug interception until board release. */
#include "bsp/m1_usb_session.h"
#include "../cdc_physical/board/board.h"
extern int active_release(void);
extern int active_echo(void);
static uint32_t expected_p, expected_u;
#define G gate_report
int active_owner_ok(void) {
    uint32_t f=0, mode=MODE;
    if (mode) { G[20]=mode; f|=1; }
    if (REG(0xc159c314u)) f|=4;
    if (REG(0xc15cb3a8u)!=0xffffffffu || REG(0xc15cb7b4u)) f|=8;
    if (REG(0xc14de474u)!=0x22800000u) f|=64;
    else {
        if (REG(0x22800028u)&(1u<<20)) f|=16;
        if (REG(0x22800008u)&(1u<<20)) f|=32;
    }
    if (REG(0x40000000u+PLUG)!=expected_p || REG(0x40000000u+UNPLUG)!=expected_u) f|=128;
    if ((m1_cpu_read_cpsr()&255u)!=0x13u) f|=256;
    if (G[50]<=M1_USB_PLUG && REG(0x300b0000u)) f|=2;
    unsigned index=G[50]==M1_USB_WAIT_PLUG?16:G[50]==M1_USB_PLUG?17:23;
    G[index]|=f;
    return !(G[16]|G[17]|G[23]);
}
static void observe_host(uint32_t p,uint32_t u) {
    expected_p=p; expected_u=u;
    G[50]=M1_USB_WAIT_PLUG;
    if (!active_owner_ok()) { G[12]=11; return; }
    while (!G[6] && G[13]<2000) {
        ++G[13];
        if (DELAY(10)) { G[12]=3; return; }
        if (!active_owner_ok()) { G[12]=11; return; }
    }
    if (!G[6]) { G[12]=6; return; }
    G[50]=M1_USB_PLUG; G[21]=TICK;
    if (G[7] || !G[14] || G[6]!=1) { G[12]=7; return; }
    if (!heartbeat(1)) { G[12]=8; return; }
    if (DELAY(1) || TICK==G[21]) { G[12]=10; return; }
    if (!active_owner_ok()) { G[12]=11; return; }
    if (G[7] || !G[14] || G[6]!=1) { G[12]=7; return; }
    G[50]=M1_USB_PREPARE;
    if (!board_prepare()) G[12]=12;
    else {
        G[51]=(uint32_t)active_echo();
        if (G[51]) G[12]=13;
    }
    if (!G[62]) {
        G[50]=M1_USB_RELEASE;
        if (!active_release()) G[62]=M1_USB_RELEASE_FAILED;
    }
    G[19]=TICK;
    if (G[62]) {
        G[50]=M1_USB_RETAIN; G[12]=14;
        /* Keep image and gate resident; yield instead of spinning on failure. */
        for (;;) (void)DELAY(1000);
    }
    G[50]=M1_USB_RELEASED;
}
#undef G
