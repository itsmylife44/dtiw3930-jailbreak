// sagepoke - SAGE container probe (milestone 1: SAFE, no command sent)
// Reuses regtool's dlopen pattern. Loads libnxclient + libsrai, joins nexus,
// allocates a SAGE RAI container and dumps its raw bytes so we can see the
// 8-block {ptr,len} layout empirically before ever issuing a SAGE command.
//
// Build (32-bit ARM, like regtool):
//   armv7a-linux-androideabi21-clang -fPIE -pie -O2 -s -o sagepoke sagepoke.c -ldl
// Run on device (over UART):
//   LD_LIBRARY_PATH=/vendor/lib:/system/lib /data/local/tmp/sagepoke dump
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
        // also show as little-endian u32 words for ptr/len spotting
        printf("   |");
        for(int j=0;j<16 && i+j<n;j+=4){
            uint32_t w; memcpy(&w,&b[i+j],4); printf(" %08x", w);
        }
        printf("\n");
    }
}

typedef void* (*fn_v)(void);
typedef int   (*fn_pv)(void*);
typedef void* (*fn_alloc)(uint32_t,uint32_t);

int main(int argc, char**argv){
    // libnxclient provides NxClient_Join (nexus session), like regtool
    void*nx = dlopen("libnxclient.so", RTLD_NOW|RTLD_GLOBAL);
    if(!nx) nx = dlopen("/vendor/lib/libnxclient.so", RTLD_NOW|RTLD_GLOBAL);
    void*nexus = dlopen("libnexus.so", RTLD_NOW|RTLD_GLOBAL);
    if(!nexus) nexus = dlopen("/vendor/lib/libnexus.so", RTLD_NOW|RTLD_GLOBAL);
    void*srai = dlopen("libsrai.so", RTLD_NOW|RTLD_GLOBAL);
    if(!srai) srai = dlopen("/vendor/lib/libsrai.so", RTLD_NOW|RTLD_GLOBAL);
    if(!srai) srai = dlopen("/system/lib/libsrai.so", RTLD_NOW|RTLD_GLOBAL);
    printf("dlopen: nxclient=%p nexus=%p srai=%p\n", nx, nexus, srai);
    if(!srai){ printf("ERR: %s\n", dlerror()); return 1; }

    int (*NxClient_Join)(void*) = nx?(int(*)(void*))dlsym(nx,"NxClient_Join"):0;
    if(NxClient_Join){ int r=NxClient_Join(NULL); printf("NxClient_Join=%d\n", r); }

    fn_v  SRAI_Container_Allocate = (fn_v) dlsym(srai,"SRAI_Container_Allocate");
    fn_pv SRAI_Container_Free     = (fn_pv)dlsym(srai,"SRAI_Container_Free");
    fn_alloc SRAI_Memory_Allocate = (fn_alloc)dlsym(srai,"SRAI_Memory_Allocate");
    void* SRAI_Platform_Init      = dlsym(srai,"SRAI_Platform_Init");
    printf("sym: Container_Allocate=%p Memory_Allocate=%p Platform_Init=%p Container_Free=%p\n",
        (void*)SRAI_Container_Allocate,(void*)SRAI_Memory_Allocate,SRAI_Platform_Init,(void*)SRAI_Container_Free);

    // SRAI_Platform_Init() may be needed to set the global SRAI context before
    // Container_Allocate works. Signature unverified -> call with no args (ARM
    // AAPCS: extra regs ignored). If it crashes we learn it needs args.
    if(argc>=2 && !strcmp(argv[1],"init") && SRAI_Platform_Init){
        int (*pi)(void)=(int(*)(void))SRAI_Platform_Init; int r=pi();
        printf("SRAI_Platform_Init()=%d\n", r);
    }

    // Allocate a tagged marker buffer so we can recognise a real SAGE pointer.
    void* marker=0;
    if(SRAI_Memory_Allocate){ marker=SRAI_Memory_Allocate(0x1000, 1); printf("SRAI_Memory_Allocate(0x1000,1)=%p\n", marker); }

    if(argc>=2 && !strcmp(argv[1],"dump") && SRAI_Container_Allocate){
        void* c = SRAI_Container_Allocate();
        printf("SRAI_Container_Allocate()=%p\n", c);
        if(c){
            hexdump("container", c, 256);
            if(SRAI_Container_Free) SRAI_Container_Free(c);
        }
    }

    // Milestone 2a: drive the Utility/Heartbeat TA end-to-end with OUR container.
    // commandId 1, empty container; success => container[+32]==0xFFFF (SAGE heartbeat).
    if(argc>=2 && !strcmp(argv[1],"heartbeat")){
        void* lu = dlopen("libsageutility.so", RTLD_NOW|RTLD_GLOBAL);
        if(!lu) lu = dlopen("/vendor/lib/libsageutility.so", RTLD_NOW|RTLD_GLOBAL);
        if(!lu) lu = dlopen("/system/lib/libsageutility.so", RTLD_NOW|RTLD_GLOBAL);
        printf("libsageutility=%p\n", lu);
        if(!lu){ printf("ERR: %s\n", dlerror()); return 1; }
        int (*Utility_ModuleInit)(int,int,void*,void*) =
            (int(*)(int,int,void*,void*))dlsym(lu,"Utility_ModuleInit");
        int (*SRAI_Module_ProcessCommand)(void*,unsigned,void*) =
            (int(*)(void*,unsigned,void*))dlsym(srai,"SRAI_Module_ProcessCommand");
        printf("sym: Utility_ModuleInit=%p ProcessCommand=%p\n",
            (void*)Utility_ModuleInit,(void*)SRAI_Module_ProcessCommand);
        if(!Utility_ModuleInit||!SRAI_Module_ProcessCommand) return 1;

        void* initctr = SRAI_Container_Allocate();
        void* hbmod = 0;
        int ir = Utility_ModuleInit(1 /*moduleId=Heartbeat*/, 0, initctr, &hbmod);
        printf("Utility_ModuleInit(1,0)=%d  handle=%p\n", ir, hbmod);
        if(SRAI_Container_Free) SRAI_Container_Free(initctr);
        if(ir || !hbmod){ printf("module init failed, stop\n"); return 1; }

        void* ctr = SRAI_Container_Allocate();
        int rc = SRAI_Module_ProcessCommand(hbmod, 1, ctr);
        unsigned sagerc = *(unsigned*)((char*)ctr+32);
        printf("Heartbeat: ProcessCommand rc=0x%x  container[+32]=0x%x  %s\n",
            rc, sagerc, (rc==0 && sagerc==0xFFFF)?"=> HEARTBEAT OK":"=> unexpected");
        hexdump("container_after", ctr, 64);
        if(SRAI_Container_Free) SRAI_Container_Free(ctr);
    }
    // Milestone 2b: drive RSA GetPublicKey (cmd 256) with a MANUALLY built
    // container. SAGE writes the pubkey (known data) to block[0] output buffer
    // that WE place -> proves the block offset is attacker-controlled end-to-end.
    // Block layout (verified): block[i].len @ (48+16*i), block[i].ptr @ (56+16*i) u64.
    if(argc>=2 && !strcmp(argv[1],"getpubkey")){
        void* lu = dlopen("libsageutility.so", RTLD_NOW|RTLD_GLOBAL);
        if(!lu) lu = dlopen("/vendor/lib/libsageutility.so", RTLD_NOW|RTLD_GLOBAL);
        if(!lu){ printf("ERR util: %s\n", dlerror()); return 1; }
        int (*Utility_ModuleInit)(int,int,void*,void*) =
            (int(*)(int,int,void*,void*))dlsym(lu,"Utility_ModuleInit");
        int (*SRAI_Module_ProcessCommand)(void*,unsigned,void*) =
            (int(*)(void*,unsigned,void*))dlsym(srai,"SRAI_Module_ProcessCommand");

        void* ictr = SRAI_Container_Allocate();
        void* rsa = 0;
        int ir = Utility_ModuleInit(2 /*RSA*/, 0, ictr, &rsa);
        printf("Utility_ModuleInit(2,0)=%d handle=%p\n", ir, rsa);
        if(SRAI_Container_Free) SRAI_Container_Free(ictr);
        if(ir || !rsa){ printf("RSA module init failed (may need DRM bin). stop.\n"); return 1; }

        unsigned keyidx = (argc>=3)?(unsigned)strtoul(argv[2],0,0):0;
        void* modbuf = SRAI_Memory_Allocate(512, 3);   // block[0] output (modulus)
        void* expbuf = SRAI_Memory_Allocate(4, 3);      // block[1] output (exponent)
        memset(modbuf,0xAA,512); memset(expbuf,0xBB,4);  // sentinel so we see SAGE writes
        char* c = (char*)SRAI_Container_Allocate();
        *(unsigned*)(c+0)  = keyidx;                      // basicIn[0] = key index
        *(unsigned*)(c+48) = 512;                         // block[0].len
        *(unsigned*)(c+56) = (unsigned)(uintptr_t)modbuf; // block[0].ptr (low)
        *(unsigned*)(c+60) = 0;                            // block[0].ptr (high)
        *(unsigned*)(c+64) = 4;                           // block[1].len
        *(unsigned*)(c+72) = (unsigned)(uintptr_t)expbuf; // block[1].ptr (low)
        *(unsigned*)(c+76) = 0;
        printf("calling GetPublicKey cmd=256 keyidx=%u modbuf=%p expbuf=%p\n", keyidx, modbuf, expbuf);
        int rc = SRAI_Module_ProcessCommand(rsa, 256, c);
        unsigned sagerc = *(unsigned*)(c+32);
        printf("ProcessCommand rc=0x%x sage_rc(container+32)=0x%x\n", rc, sagerc);
        hexdump("modulus(block0)", modbuf, 64);
        hexdump("exponent(block1)", expbuf, 4);
        hexdump("container", c, 96);
        if(SRAI_Container_Free) SRAI_Container_Free(c);
    }
    // Fuzz vehicle: load an arbitrary file as a module's DRM bin at RUNTIME.
    // SAGE's loader parses the SBL header (sizes/offsets) before verifying the
    // signature -> malformed length fields may trigger OOB in the loader.
    // Runtime path => a crash just resets SAGE (no boot-loop), recoverable.
    //   sagepoke modinit <moduleId> <binpath>
    if(argc>=4 && !strcmp(argv[1],"modinit")){
        unsigned mod = (unsigned)strtoul(argv[2],0,0);
        const char* path = argv[3];
        void* lu = dlopen("libsageutility.so", RTLD_NOW|RTLD_GLOBAL);
        if(!lu) lu = dlopen("/vendor/lib/libsageutility.so", RTLD_NOW|RTLD_GLOBAL);
        if(!lu){ printf("ERR util: %s\n", dlerror()); return 1; }
        int (*Utility_ModuleInit)(int,const char*,void*,void*) =
            (int(*)(int,const char*,void*,void*))dlsym(lu,"Utility_ModuleInit");
        if(!Utility_ModuleInit){ printf("ERR no Utility_ModuleInit\n"); return 1; }
        void* ictr = SRAI_Container_Allocate();
        void* h = 0;
        printf("MODINIT_START mod=%u path=%s\n", mod, path);
        fflush(stdout);
        int ir = Utility_ModuleInit((int)mod, path, ictr, &h);
        printf("MODINIT_DONE mod=%u rc=0x%x handle=%p\n", mod, ir, h);
        if(SRAI_Container_Free) SRAI_Container_Free(ictr);
        return 0;
    }

    // Probe: attach a block to the (working) Heartbeat command and read back
    // how ContainerAddressToOffset converted it. Heartbeat ignores blocks, but
    // the shared machinery still converts any nonzero block ptr->offset in place.
    // This empirically shows whether AddrToOffset accepts an out-of-region addr.
    if(argc>=2 && !strcmp(argv[1],"hbpoke")){
        void* lu = dlopen("libsageutility.so", RTLD_NOW|RTLD_GLOBAL);
        if(!lu) lu = dlopen("/vendor/lib/libsageutility.so", RTLD_NOW|RTLD_GLOBAL);
        if(!lu){ printf("ERR util: %s\n", dlerror()); return 1; }
        int (*Utility_ModuleInit)(int,int,void*,void*) =
            (int(*)(int,int,void*,void*))dlsym(lu,"Utility_ModuleInit");
        int (*SRAI_Module_ProcessCommand)(void*,unsigned,void*) =
            (int(*)(void*,unsigned,void*))dlsym(srai,"SRAI_Module_ProcessCommand");
        void* ictr = SRAI_Container_Allocate(); void* hb=0;
        int ir = Utility_ModuleInit(1,0,ictr,&hb);
        if(SRAI_Container_Free) SRAI_Container_Free(ictr);
        printf("hb init=%d handle=%p\n", ir, hb);
        if(ir||!hb) return 1;

        void* sbuf = SRAI_Memory_Allocate(0x1000, 1);
        unsigned long base=(unsigned long)(uintptr_t)sbuf;
        struct { const char* tag; unsigned long addr; } tests[] = {
            {"valid SRAI buf", base},
            {"buf+0x100000 (1MB, in?)", base+0x100000UL},
            {"buf+0x1000000 (16MB, likely OOR)", base+0x1000000UL},
            {"0x10000000 (arbitrary phys-ish)", 0x10000000UL},
        };
        for(unsigned t=0;t<sizeof(tests)/sizeof(tests[0]);t++){
            char* c=(char*)SRAI_Container_Allocate();
            *(unsigned*)(c+48)=0x100;                        // block0.len
            *(unsigned*)(c+56)=(unsigned)tests[t].addr;      // block0.ptr low
            *(unsigned*)(c+60)=0;
            int rc=SRAI_Module_ProcessCommand(hb,1,c);
            unsigned sagerc=*(unsigned*)(c+32);
            unsigned conv_lo=*(unsigned*)(c+56), conv_hi=*(unsigned*)(c+60);
            printf("[%s] addr=0x%lx -> rc=0x%x hb=0x%x  converted_offset=0x%x%08x %s\n",
                tests[t].tag, tests[t].addr, rc, sagerc, conv_hi, conv_lo,
                (conv_lo||conv_hi)?"(ACCEPTED)":"(rejected->0)");
            if(SRAI_Container_Free) SRAI_Container_Free(c);
        }
    }
    // modscan: which Utility modules init without a DRM bin (rc=0, handle!=0)
    if(argc>=2 && !strcmp(argv[1],"modscan")){
        void* lu = dlopen("libsageutility.so", RTLD_NOW|RTLD_GLOBAL);
        if(!lu) lu = dlopen("/vendor/lib/libsageutility.so", RTLD_NOW|RTLD_GLOBAL);
        if(!lu) lu = dlopen("/system/lib/libsageutility.so", RTLD_NOW|RTLD_GLOBAL);
        if(!lu){ printf("ERR util: %s\n", dlerror()); return 1; }
        int (*MI)(int,void*,void*,void*) = (int(*)(int,void*,void*,void*))dlsym(lu,"Utility_ModuleInit");
        int (*MU)(void*) = (int(*)(void*))dlsym(lu,"Utility_ModuleUninit");
        for(int m=0;m<16;m++){
            void* ic = SRAI_Container_Allocate(); void* h=0;
            int r = MI(m, (void*)0, ic, &h);
            printf("MODSCAN mod=%d rc=0x%x handle=%p\n", m, r, h);
            if(SRAI_Container_Free) SRAI_Container_Free(ic);
            if(!r && h && MU) MU(h);
            fflush(stdout);
        }
    }
    // cmdscan <mod> <lo> <hi>: for a module that inits, probe command ids
    if(argc>=5 && !strcmp(argv[1],"cmdscan")){
        int m=atoi(argv[2]); unsigned lo=strtoul(argv[3],0,0), hi=strtoul(argv[4],0,0);
        void* lu = dlopen("libsageutility.so", RTLD_NOW|RTLD_GLOBAL);
        if(!lu) lu = dlopen("/vendor/lib/libsageutility.so", RTLD_NOW|RTLD_GLOBAL);
        if(!lu){ printf("ERR util: %s\n", dlerror()); return 1; }
        int (*MI)(int,void*,void*,void*) = (int(*)(int,void*,void*,void*))dlsym(lu,"Utility_ModuleInit");
        int (*PC)(void*,unsigned,void*) = (int(*)(void*,unsigned,void*))dlsym(srai,"SRAI_Module_ProcessCommand");
        void* ic = SRAI_Container_Allocate(); void* h=0;
        int ir = MI(m,(void*)0,ic,&h);
        printf("CMDSCAN init mod=%d rc=0x%x handle=%p\n", m, ir, h);
        if(SRAI_Container_Free) SRAI_Container_Free(ic);
        if(ir||!h) return 1;
        for(unsigned c=lo;c<=hi;c++){
            void* ctr = SRAI_Container_Allocate();
            int rc = PC(h,c,ctr);
            unsigned sr = *(unsigned*)((char*)ctr+32);
            if(rc!=3 || sr!=0) printf("CMD c=%u rc=0x%x sage=0x%x\n", c, rc, sr);
            if(SRAI_Container_Free) SRAI_Container_Free(ctr);
            fflush(stdout);
        }
        printf("CMDSCAN done\n");
    }
    // ssd: probe reachability of the SSD secure-store TA from our root client.
    // SAFE: only loads libsagessd and reads default settings into OUR buffer.
    if(argc>=2 && !strcmp(argv[1],"ssd")){
        void* ls = dlopen("libsagessd.so", RTLD_NOW|RTLD_GLOBAL);
        if(!ls) ls = dlopen("/vendor/lib/libsagessd.so", RTLD_NOW|RTLD_GLOBAL);
        if(!ls) ls = dlopen("/system/lib/libsagessd.so", RTLD_NOW|RTLD_GLOBAL);
        printf("libsagessd=%p\n", ls);
        if(!ls){ printf("ERR: %s\n", dlerror()); return 1; }
        void* f_def = dlsym(ls,"SSD_RPMB_Get_Default_Settings");
        void* f_init= dlsym(ls,"SSD_ModuleInit");
        void* f_rpmbinit = dlsym(ls,"SSD_RPMB_Init");
        void* f_op  = dlsym(ls,"SSD_RPMB_Operation");
        printf("sym: Get_Default_Settings=%p ModuleInit=%p RPMB_Init=%p RPMB_Operation=%p\n",
               f_def, f_init, f_rpmbinit, f_op);
        static unsigned char s[512];
        memset(s,0,sizeof(s));
        if(f_def){
            int (*gd)(void*) = (int(*)(void*))f_def;
            int r = gd(s);
            printf("SSD_RPMB_Get_Default_Settings=%d\n", r);
            hexdump("ssd_settings", s, 80);
        }
        if(f_init){
            const char* binp = (argc>=3)?argv[2]:"/vendor/bin/sage_ta_ssd.bin";
            int (*mi)(unsigned,const char*,void*,void*) = (int(*)(unsigned,const char*,void*,void*))f_init;
            void* h=0;
            printf("SSD_ModuleInit(1,\"%s\",settings,&h) ...\n", binp); fflush(stdout);
            int r = mi(1, binp, s, &h);
            printf("SSD_ModuleInit => rc=0x%x handle=%p\n", r, h);
            if(!r && h) printf("SSD_TA_INIT_OK handle=%p\n", h);
            else { hexdump("settings_after", s, 80); }
        }
    }

    // SSDTl path (the REAL runtime init nxssd uses): Get_Default_Settings + Init.
    if(argc>=2 && !strcmp(argv[1],"ssdtl")){
        void* ls = dlopen("libsagessd.so", RTLD_NOW|RTLD_GLOBAL);
        if(!ls) ls = dlopen("/vendor/lib/libsagessd.so", RTLD_NOW|RTLD_GLOBAL);
        printf("libsagessd=%p\n", ls);
        if(!ls){ printf("ERR: %s\n", dlerror()); return 1; }
        void* f_gd  = dlsym(ls,"SSDTl_Get_Default_Settings");
        void* f_ini = dlsym(ls,"SSDTl_Init");
        void* f_run = dlsym(ls,"SSDTl_Running_Operation");
        void* f_vgd = dlsym(ls,"SSD_VFS_Get_Default_Settings");
        void* f_vop = dlsym(ls,"SSD_VFS_Operation");
        printf("sym: SSDTl_GetDef=%p SSDTl_Init=%p Running=%p VFS_GetDef=%p VFS_Op=%p\n",
               f_gd, f_ini, f_run, f_vgd, f_vop);
        static unsigned char st[1024];
        memset(st,0,sizeof(st));
        if(f_gd){
            int (*gd)(void*) = (int(*)(void*))f_gd;
            int r = gd(st);
            printf("SSDTl_Get_Default_Settings=%d\n", r);
            hexdump("ssdtl_settings", st, 96);
        }
        if(f_ini){
            int (*ini)(void*) = (int(*)(void*))f_ini;
            printf("calling SSDTl_Init(settings) ...\n"); fflush(stdout);
            int r = ini(st);
            printf("SSDTl_Init => rc=0x%x\n", r);
            if(!r) printf("SSDTL_INIT_OK\n");
        }
    }
    return 0;
}
