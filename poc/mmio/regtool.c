// regtool - userspace SoC MMIO read/write + OTP/MSP dumper for TIM DTIW3930 (BCM72180)
// Uses the Nexus client interface. Build: 32-bit ARM. dlopen avoids link-time dep issues.
//   LD_LIBRARY_PATH=/vendor/lib:/system/lib ./regtool dump 0x457100 8
//   ./regtool otp 0 24          (JTAG-OTP rows)
//   ./regtool msp 300 32        (Manufacturing Secure Programming words)
//   ./regtool otpkey 0          (OTP key info)
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>

typedef int  (*fn_join)(const void *pSettings);
typedef void (*fn_uninit)(void);
typedef int  (*fn_rd)(uint32_t addr, uint32_t *pValue);
typedef int  (*fn_wr)(uint32_t addr, uint32_t value);
typedef int  (*fn_msp)(unsigned idx, void *out);
typedef int  (*fn_otpkey)(unsigned idx, void *out);

static fn_join p_join; static fn_uninit p_uninit;
static fn_rd p_read; static fn_wr p_write;
static fn_msp p_msp; static fn_otpkey p_otpkey;

static uint32_t rd(uint32_t a){ uint32_t v=0; p_read(a,&v); return v; }
static void     wr(uint32_t a,uint32_t v){ p_write(a,v); }

#define OTP_BASE 0x457100u
#define OTP_CTRL 0x457104u
#define OTP_ADDR 0x457110u
#define OTP_DATA 0x457114u
#define OTP_STAT 0x45711Cu
static uint32_t otp_read_row(uint32_t row){
    uint32_t v = rd(OTP_CTRL);
    wr(OTP_CTRL, v | 1u);
    wr(OTP_ADDR, row);
    wr(OTP_BASE, 1u);
    for(int i=0;i<200;i++){ if(rd(OTP_STAT)&2u) break; usleep(5000); }
    wr(OTP_BASE, 0u);
    return rd(OTP_DATA);
}

static void *dl(const char *name){
    void *h = dlopen(name, RTLD_NOW|RTLD_GLOBAL);
    if(!h) fprintf(stderr,"dlopen %s: %s\n", name, dlerror());
    return h;
}

int main(int argc,char**argv){
    void *hn = dl("libnexus.so");
    void *hc = dl("libnxclient.so");
    if(!hn) return 2;
    p_read   = (fn_rd)dlsym(hn,"NEXUS_Platform_ReadRegister");
    p_write  = (fn_wr)dlsym(hn,"NEXUS_Platform_WriteRegister");
    p_msp    = (fn_msp)dlsym(hn,"NEXUS_OtpMsp_Read");
    p_otpkey = (fn_otpkey)dlsym(hn,"NEXUS_OtpKey_GetInfo");
    p_join   = (fn_join)dlsym(hc?hc:hn,"NxClient_Join");
    p_uninit = (fn_uninit)dlsym(hc?hc:hn,"NxClient_Uninit");
    if(!p_read||!p_write){ fprintf(stderr,"missing reg syms\n"); return 3; }
    if(p_join){ int r=p_join(NULL); if(r){ fprintf(stderr,"NxClient_Join failed:%d\n",r); return 4; } }

    int rc=0;
    if(argc>=3 && !strcmp(argv[1],"rd")){
        uint32_t a=strtoul(argv[2],0,0); printf("0x%08x: 0x%08x\n",a,rd(a));
    } else if(argc>=4 && !strcmp(argv[1],"wr")){
        wr(strtoul(argv[2],0,0),(uint32_t)strtoul(argv[3],0,0)); printf("ok\n");
    } else if(argc>=3 && !strcmp(argv[1],"dump")){
        uint32_t a=strtoul(argv[2],0,0), n=argc>=4?(uint32_t)strtoul(argv[3],0,0):16;
        for(uint32_t i=0;i<n;i++) printf("0x%08x: 0x%08x\n",a+4*i,rd(a+4*i));
    } else if(argc>=3 && !strcmp(argv[1],"otp")){
        uint32_t r0=strtoul(argv[2],0,0), n=argc>=4?(uint32_t)strtoul(argv[3],0,0):1;
        for(uint32_t r=r0;r<r0+n;r++) printf("otp[%3u] = 0x%08x\n",r,otp_read_row(r));
    } else if(argc>=3 && !strcmp(argv[1],"msp")){
        if(!p_msp){ fprintf(stderr,"no NEXUS_OtpMsp_Read\n"); return 5; }
        uint32_t i0=strtoul(argv[2],0,0), n=argc>=4?(uint32_t)strtoul(argv[3],0,0):1;
        for(uint32_t i=i0;i<i0+n;i++){
            unsigned char buf[64]; memset(buf,0,sizeof(buf));
            int r=p_msp(i,buf);
            uint32_t w0=buf[0]|(buf[1]<<8)|(buf[2]<<16)|((uint32_t)buf[3]<<24);
            uint32_t w1=buf[4]|(buf[5]<<8)|(buf[6]<<16)|((uint32_t)buf[7]<<24);
            printf("msp[%3u] rc=%d : %08x %08x\n",i,r,w0,w1);
        }
    } else if(argc>=2 && !strcmp(argv[1],"otpkey")){
        if(!p_otpkey){ fprintf(stderr,"no NEXUS_OtpKey_GetInfo\n"); return 6; }
        uint32_t i0=argc>=3?(uint32_t)strtoul(argv[2],0,0):0;
        unsigned char buf[96]; memset(buf,0,sizeof(buf));
        int r=p_otpkey(i0,buf);
        printf("otpkey[%u] rc=%d :\n",i0,r);
        for(int j=0;j<64;j+=16){ printf("  +%02x:",j); for(int k=0;k<16;k++) printf(" %02x",buf[j+k]); printf("\n"); }
    } else if(argc>=2 && !strcmp(argv[1],"bmrc")){
        // BMRC access-control checkers: reg = 0x1908000 + checker*0xC0 + 4*field
        // ONLY read defined field indices (reserved ones hang the bus).
        uint32_t n = argc>=3?(uint32_t)strtoul(argv[2],0,0):24;
        for(uint32_t c=0;c<n;c++){
            uint32_t cb = 0x1908000u + c*0xC0u;
            uint32_t ctrl=rd(cb+0*4), base=rd(cb+1*4), end=rd(cb+2*4);
            printf("chk%2u ctrl=%08x range=%08x..%08x\n", c, ctrl, base<<8, (end<<8)|0xff);
            printf("      client[5-8]=%08x %08x %08x %08x  [13-16]=%08x %08x %08x %08x\n",
                rd(cb+5*4),rd(cb+6*4),rd(cb+7*4),rd(cb+8*4),
                rd(cb+13*4),rd(cb+14*4),rd(cb+15*4),rd(cb+16*4));
        }
    } else {
        fprintf(stderr,"usage: %s rd <a> | wr <a> <v> | dump <a> <n> | otp <row> <n> | msp <idx> <n> | otpkey <idx> | bmrc <n>\n",argv[0]);
        rc=1;
    }
    if(p_uninit) p_uninit();
    return rc;
}
