// arbprobe - Anti-Rollback TA (platform 262 / module 1) probe via libsrai.
// Reuses sagepoke's proven NxClient_Join harness. Drives the generic SRAI
// platform/module API directly (no high-level wrapper lib), because the
// anti-rollback TA has no userspace helper .so.
//
// Container layout (verified earlier): 176 bytes.
//   basic params:  u32 at +0, +4, ... (12 slots, 0..0x2c)
//   8 ptr-slots:   block[i].len @ (48+16*i),  block[i].ptr @ (56+16*i) as u64
//   SAGE return:   container[+32] (sage_rc)
//
// Build (32-bit ARM, like sagepoke/regtool):
//   armv7a-linux-androideabi21-clang -fPIE -pie -O2 -s -o arbprobe arbprobe.c -ldl
// Run on device (over UART), as root:
//   LD_LIBRARY_PATH=/vendor/lib:/system/lib /data/local/tmp/arbprobe open
//
// Stages:
//   open                 - Stage 1 (ZERO write risk): join nexus, open platform
//                          262, init module 1, report the handle. Answers the
//                          gating question "can we reach the anti-rollback TA?"
//   cmdscan <lo> <hi>    - Stage 2 (low risk): after open, send EMPTY containers
//                          for each cmdId in [lo,hi]; print rc + sage_rc for any
//                          that is not the "unknown command" default. No data in,
//                          so no attacker-controlled write is attempted yet.
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <dlfcn.h>

static void hexdump(const char*tag, void*p, int n){
    unsigned char*b=(unsigned char*)p;
    printf("%s @%p (%d bytes):\n", tag, p, n);
    for(int i=0;i<n;i+=16){
        printf("  +%03x:", i);
        for(int j=0;j<16 && i+j<n;j++) printf(" %02x", b[i+j]);
        printf("   |");
        for(int j=0;j<16 && i+j<n;j+=4){ uint32_t w; memcpy(&w,&b[i+j],4); printf(" %08x", w); }
        printf("\n");
    }
}

typedef void* (*fn_v)(void);
typedef int   (*fn_pv)(void*);

int main(int argc, char**argv){
    if(argc<2){ printf("usage: arbprobe open | cmdscan <lo> <hi>\n"); return 2; }

    void*nx    = dlopen("libnxclient.so", RTLD_NOW|RTLD_GLOBAL);
    if(!nx)    nx    = dlopen("/vendor/lib/libnxclient.so", RTLD_NOW|RTLD_GLOBAL);
    void*nexus = dlopen("libnexus.so",    RTLD_NOW|RTLD_GLOBAL);
    if(!nexus) nexus = dlopen("/vendor/lib/libnexus.so",    RTLD_NOW|RTLD_GLOBAL);
    void*srai  = dlopen("libsrai.so",     RTLD_NOW|RTLD_GLOBAL);
    if(!srai)  srai  = dlopen("/vendor/lib/libsrai.so",     RTLD_NOW|RTLD_GLOBAL);
    if(!srai)  srai  = dlopen("/system/lib/libsrai.so",     RTLD_NOW|RTLD_GLOBAL);
    printf("dlopen: nxclient=%p nexus=%p srai=%p\n", nx, nexus, srai);
    if(!srai){ printf("ERR srai: %s\n", dlerror()); return 1; }

    int (*NxClient_Join)(void*) = nx?(int(*)(void*))dlsym(nx,"NxClient_Join"):0;
    if(NxClient_Join){ int r=NxClient_Join(NULL); printf("NxClient_Join=%d\n", r); }

    // Generic SRAI platform/module API.
    //   SRAI_Platform_Open(u32 platformId, u32* pState, void** pPlatform)
    //   SRAI_Platform_Init(void* platform, void* settings)            [settings=0]
    //   SRAI_Module_Init_Ext(void* platform, u32 moduleId, void* container,
    //                        void** pHandle, u32 flags)               [container=0,flags=0]
    //   SRAI_Module_ProcessCommand(void* handle, u32 cmdId, void* container)
    int (*P_Open)(unsigned,unsigned*,void**) =
        (int(*)(unsigned,unsigned*,void**))dlsym(srai,"SRAI_Platform_Open");
    int (*P_Init)(void*,void*) =
        (int(*)(void*,void*))dlsym(srai,"SRAI_Platform_Init");
    int (*M_InitExt)(void*,unsigned,void*,void**,unsigned) =
        (int(*)(void*,unsigned,void*,void**,unsigned))dlsym(srai,"SRAI_Module_Init_Ext");
    int (*M_Init)(void*,unsigned,void*,void**) =
        (int(*)(void*,unsigned,void*,void**))dlsym(srai,"SRAI_Module_Init");
    int (*M_Proc)(void*,unsigned,void*) =
        (int(*)(void*,unsigned,void*))dlsym(srai,"SRAI_Module_ProcessCommand");
    fn_v  C_Alloc = (fn_v) dlsym(srai,"SRAI_Container_Allocate");
    fn_pv C_Free  = (fn_pv)dlsym(srai,"SRAI_Container_Free");
    int (*M_Uninit)(void*) = (int(*)(void*))dlsym(srai,"SRAI_Module_Uninit");
    printf("sym: P_Open=%p P_Init=%p M_InitExt=%p M_Init=%p M_Proc=%p C_Alloc=%p\n",
        (void*)P_Open,(void*)P_Init,(void*)M_InitExt,(void*)M_Init,(void*)M_Proc,(void*)C_Alloc);
    if(!P_Open||!C_Alloc||!M_Proc){ printf("ERR missing SRAI symbols\n"); return 1; }

    const unsigned ARB_PLATFORM = 262; // 0x106 anti-rollback
    const unsigned ARB_MODULE   = 1;

    unsigned state = 0; void* plat = 0;
    int ro = P_Open(ARB_PLATFORM, &state, &plat);
    printf("SRAI_Platform_Open(%u) => rc=0x%x state=%u plat=%p\n", ARB_PLATFORM, ro, state, plat);
    if(ro || !plat){ printf("ARB platform not reachable (rc=0x%x). stop.\n", ro); return 1; }

    if(state != 1 && P_Init){
        int ri = P_Init(plat, 0);
        printf("SRAI_Platform_Init(plat,0) => rc=0x%x\n", ri);
    }

    void* h = 0;
    int ri;
    if(M_InitExt){ ri = M_InitExt(plat, ARB_MODULE, 0, &h, 0); printf("SRAI_Module_Init_Ext(plat,%u,0,&h,0) => rc=0x%x handle=%p\n", ARB_MODULE, ri, h); }
    else         { ri = M_Init(plat, ARB_MODULE, 0, &h);       printf("SRAI_Module_Init(plat,%u,0,&h) => rc=0x%x handle=%p\n",      ARB_MODULE, ri, h); }
    if(ri || !h){ printf("ARB module init failed (rc=0x%x). stop.\n", ri); return 1; }
    printf("ARB_MODULE_OPEN_OK platform=262 module=1 handle=%p state=%u\n", h, state);

    if(!strcmp(argv[1],"open")){
        if(M_Uninit) M_Uninit(h);
        printf("done (stage1).\n");
        return 0;
    }

    if(!strcmp(argv[1],"cmdscan") && argc>=4){
        unsigned lo=strtoul(argv[2],0,0), hi=strtoul(argv[3],0,0);
        printf("CMDSCAN platform=262 module=1 range=[%u,%u] (empty containers)\n", lo, hi);
        for(unsigned c=lo;c<=hi;c++){
            char* ctr=(char*)C_Alloc();
            if(!ctr){ printf("CMD c=%u ERR no container\n", c); continue; }
            int rc = M_Proc(h, c, ctr);
            unsigned sr = *(unsigned*)(ctr+32);
            // rc 3 / sage 0 observed earlier as the "unknown/ignored" default on
            // the utility TA; print anything that differs so real commands stand out.
            if(!(rc==3 && sr==0)) printf("CMD c=%u rc=0x%x sage_rc=0x%x\n", c, rc, sr);
            if(C_Free) C_Free(ctr);
            fflush(stdout);
        }
        printf("CMDSCAN done\n");
        if(M_Uninit) M_Uninit(h);
        return 0;
    }

    printf("unknown mode\n");
    if(M_Uninit) M_Uninit(h);
    return 2;
}
