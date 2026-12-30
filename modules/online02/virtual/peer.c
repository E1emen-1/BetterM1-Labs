#include "virtual_sd.h"
#include "devfs.h"
#include "yl_online.h"
#include "stream.h"

static virtual_sd_t card;
static virtual_sd_session_t session;
static const yl_sd_ops ops = DEVFS_SD_OPS_INIT;

int mount02(int fresh) {
    if (fresh && virtual_sd_init(&card)) return 1;
    if (virtual_sd_open(&card, &session) || devfs_mount(&session.dev)) return 2;
    yl_set_sd(&ops);
    return 0;
}
int unmount02(int last) {
    yl_stream_reset();
    yl_set_sd(NULL);
    if (devfs_unmount() || card.dirty || virtual_sd_close(&session)) return 1;
    virtual_sd_set_present(&card, 0);
    virtual_sd_set_present(&card, 1);
    if (last) virtual_sd_destroy(&card);
    return 0;
}
