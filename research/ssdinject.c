// ssdinject - ptrace call-injector for nxssd to reuse its live SSD session.
// STAGED. Stage 1 (probe): attach, find libsagessd base, read the 'interface'
// session global, read a few library data words. No function calls yet.
// Build: armv7a-linux-androideabi21-clang -fPIE -pie -O2 -static-ish
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dirent.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <time.h>
#include <asm/ptrace.h>
#ifndef __WALL
#define __WALL 0x40000000
#endif

// libsagessd file offsets (thumb funcs carry +1 in the symbol value)
#define OFF_INTERFACE     0x7000  // real SSDTl session ptr global (SSDTl_Init str r0,[r7]); 0x70c0 was a different 'interface' global
#define OFF_VFS_GETDEF    0x0     // TODO fill from readelf (SSD_VFS_Get_Default_Settings)
#define OFF_VFS_OP        0x46f5  // SSD_VFS_Operation (thumb)

static int find_pid(const char* name){
    DIR* d = opendir("/proc"); if(!d) return -1;
    struct dirent* e; int pid=-1;
    while((e=readdir(d))){
        if(e->d_name[0]<'0'||e->d_name[0]>'9') continue;
        char p[64]; snprintf(p,sizeof(p),"/proc/%s/cmdline",e->d_name);
        int fd=open(p,O_RDONLY); if(fd<0) continue;
        char buf[256]; int n=read(fd,buf,sizeof(buf)-1); close(fd);
        if(n<=0) continue; buf[n]=0;
        // cmdline is NUL-separated; argv0 is the exe path
        if(strstr(buf,name)){ pid=atoi(e->d_name); break; }
    }
    closedir(d); return pid;
}

// find load base of a mapped file (lowest address of any mapping of it)
static unsigned long find_base(int pid, const char* soname){
    char p[64]; snprintf(p,sizeof(p),"/proc/%d/maps",pid);
    FILE* f=fopen(p,"r"); if(!f) return 0;
    char line[512]; unsigned long best=0;
    while(fgets(line,sizeof(line),f)){
        if(strstr(line,soname)){
            unsigned long lo=strtoul(line,0,16);
            if(!best||lo<best) best=lo;
        }
    }
    fclose(f); return best;
}

static int seize_all(int pid, int* tids, int max){
    char tp[64]; snprintf(tp,sizeof(tp),"/proc/%d/task",pid);
    DIR* td=opendir(tp); if(!td) return -1; int nt=0; struct dirent* te;
    while((te=readdir(td)) && nt<max){
        if(te->d_name[0]<'0'||te->d_name[0]>'9') continue;
        int t=atoi(te->d_name);
        if(ptrace(PTRACE_SEIZE,t,0,0)==0) tids[nt++]=t;
    }
    closedir(td); return nt;
}

// call fn(a0..a3) in the (seized+stopped) thread tid; return r0. lr=0 -> trap at 0.
static unsigned long call_remote(int tid, struct pt_regs* saved, unsigned long fn,
        unsigned long a0,unsigned long a1,unsigned long a2,unsigned long a3,
        unsigned long new_sp){
    struct pt_regs r = *saved;
    r.ARM_r0=a0; r.ARM_r1=a1; r.ARM_r2=a2; r.ARM_r3=a3;
    r.ARM_sp = new_sp & ~7UL; r.ARM_lr = 0;
    unsigned long thumb = fn & 1; r.ARM_pc = fn & ~1UL;
    if(thumb) r.ARM_cpsr |= 0x20; else r.ARM_cpsr &= ~0x20UL;
    if(ptrace(PTRACE_SETREGS,tid,0,&r)<0){ printf("SETREGS fail %s\n",strerror(errno)); return (unsigned long)-1; }
    ptrace(PTRACE_CONT,tid,0,0);
    time_t t0=time(0);
    for(;;){
        int st; int w=waitpid(tid,&st,__WALL|WNOHANG);
        if(w<0) return (unsigned long)-1;
        if(w==0){
            if(time(0)-t0 > 20){ printf("  (call TIMEOUT - bailing)\n"); return (unsigned long)-2; }
            usleep(20000); continue;
        }
        if(!WIFSTOPPED(st)) return (unsigned long)-1;
        int sig=WSTOPSIG(st);
        struct pt_regs cur; ptrace(PTRACE_GETREGS,tid,0,&cur);
        if(sig==SIGSEGV && (cur.ARM_pc&~1UL)==0) return cur.ARM_r0;   // clean return
        if(sig==SIGSEGV||sig==SIGILL||sig==SIGBUS){
            printf("  (call fault sig=%d pc=0x%lx r0=0x%lx)\n",sig,(unsigned long)cur.ARM_pc,(unsigned long)cur.ARM_r0);
            return cur.ARM_r0;
        }
        ptrace(PTRACE_CONT,tid,0,(void*)(long)sig); // pass through other signals
    }
}

static int mem_read(int pid, unsigned long addr, void* out, size_t len){
    struct iovec local  = { out, len };
    struct iovec remote = { (void*)addr, len };
    ssize_t n = syscall(SYS_process_vm_readv, pid, &local, 1UL, &remote, 1UL, 0UL);
    return (n==(ssize_t)len)?0:-1;
}
static int mem_write(int pid, unsigned long addr, const void* in, size_t len){
    struct iovec local  = { (void*)in, len };
    struct iovec remote = { (void*)addr, len };
    ssize_t n = syscall(SYS_process_vm_writev, pid, &local, 1UL, &remote, 1UL, 0UL);
    return (n==(ssize_t)len)?0:-1;
}

int main(int argc, char** argv){
    const char* mode = argc>=2?argv[1]:"probe";
    int pid = find_pid("nxssd");
    if(pid<0){ printf("nxssd not found\n"); return 1; }
    unsigned long base = find_base(pid, "libsagessd.so");
    printf("nxssd pid=%d  libsagessd base=0x%lx\n", pid, base);
    if(!base){ printf("no libsagessd base\n"); return 1; }

    if(!strcmp(mode,"probe")){
        // read the session global (8 bytes) WITHOUT ptrace first (root /proc/mem)
        unsigned long iface=0;
        if(mem_read(pid, base+OFF_INTERFACE, &iface, 8)==0)
            printf("interface@0x%lx = 0x%lx  (session ptr; non-zero => live)\n",
                   base+OFF_INTERFACE, iface);
        else
            printf("mem_read interface FAILED errno=%d (%s)\n", errno, strerror(errno));
        // dump 32 bytes around it for context
        unsigned char b[32];
        if(mem_read(pid, base+OFF_INTERFACE, b, 32)==0){
            printf("bytes:");
            for(int i=0;i<32;i++) printf(" %02x", b[i]);
            printf("\n");
        }
        // if session ptr valid, peek first 64 bytes of the session object
        if(iface){
            unsigned char s[64];
            if(mem_read(pid, iface, s, 64)==0){
                printf("session[0..64]:");
                for(int i=0;i<64;i++){ if(i%16==0)printf("\n  +%02x:",i); printf(" %02x", s[i]); }
                printf("\n");
            } else printf("could not read session object @0x%lx\n", iface);
        }
        return 0;
    }
    if(!strcmp(mode,"capture")){
        // ptrace all threads, breakpoint SSD_VFS_Operation (+SSD_RPMB_Operation),
        // wait for a hit, dump r0 (request struct). SEIZE all tids first so an
        // untraced thread hitting the BKPT can't crash nxssd.
        unsigned long bp_vfs  = base + 0x46f4;   // SSD_VFS_Operation (thumb, even)
        unsigned long bp_rpmb = base + 0x33a4;   // SSD_RPMB_Operation
        int timeout = (argc>=3)?atoi(argv[2]):60;

        // enumerate threads
        char tp[64]; snprintf(tp,sizeof(tp),"/proc/%d/task",pid);
        DIR* td=opendir(tp); if(!td){ perror("opendir task"); return 1; }
        int tids[256], nt=0; struct dirent* te;
        while((te=readdir(td)) && nt<256){
            if(te->d_name[0]<'0'||te->d_name[0]>'9') continue;
            tids[nt++]=atoi(te->d_name);
        }
        closedir(td);
        printf("seizing %d threads of nxssd...\n", nt);
        for(int i=0;i<nt;i++){
            if(ptrace(PTRACE_SEIZE, tids[i], 0, 0)<0)
                printf("  SEIZE %d failed: %s\n", tids[i], strerror(errno));
        }
        // interrupt+wait main tid to be able to write memory
        ptrace(PTRACE_INTERRUPT, pid, 0, 0);
        int st; waitpid(pid, &st, __WALL);

        // save+arm breakpoints via POKETEXT (handles icache)
        unsigned long save_vfs = ptrace(PTRACE_PEEKTEXT, pid, (void*)(bp_vfs&~3UL), 0);
        unsigned long save_rpmb= ptrace(PTRACE_PEEKTEXT, pid, (void*)(bp_rpmb&~3UL),0);
        // thumb BKPT 0xBE00 at the (even) target; patch the correct half-word
        unsigned long w_vfs = save_vfs, w_rpmb = save_rpmb;
        int sh_vfs  = (bp_vfs &2)?16:0;  w_vfs  = (w_vfs  & ~(0xFFFFUL<<sh_vfs))  | ((unsigned long)0xBE00<<sh_vfs);
        int sh_rpmb = (bp_rpmb&2)?16:0;  w_rpmb = (w_rpmb & ~(0xFFFFUL<<sh_rpmb)) | ((unsigned long)0xBE00<<sh_rpmb);
        ptrace(PTRACE_POKETEXT, pid, (void*)(bp_vfs&~3UL),  (void*)w_vfs);
        ptrace(PTRACE_POKETEXT, pid, (void*)(bp_rpmb&~3UL), (void*)w_rpmb);
        printf("armed BKPT @VFS=0x%lx RPMB=0x%lx. continuing; waiting %ds for a hit...\n",
               bp_vfs, bp_rpmb, timeout);

        // continue all tids
        for(int i=0;i<nt;i++) ptrace(PTRACE_CONT, tids[i], 0, 0);

        // wait for a SIGTRAP hit
        time_t t0=time(0); int hit_pid=-1; struct pt_regs regs;
        while(time(0)-t0 < timeout){
            int w = waitpid(-1, &st, __WALL|WNOHANG);
            if(w<=0){ usleep(50000); continue; }
            if(WIFSTOPPED(st) && WSTOPSIG(st)==SIGTRAP){
                struct iovec iv={&regs,sizeof(regs)};
                if(ptrace(PTRACE_GETREGSET, w, (void*)1 /*NT_PRSTATUS*/, &iv)<0){
                    // fallback to GETREGS (ARM)
                    ptrace(PTRACE_GETREGS, w, 0, &regs);
                }
                unsigned long pc = regs.ARM_pc;
                if(pc==bp_vfs||pc==(bp_vfs|1)||pc==bp_rpmb||pc==(bp_rpmb|1)){
                    hit_pid=w; break;
                }
                // not our bp; resume
                ptrace(PTRACE_CONT, w, 0, 0);
            } else if(WIFSTOPPED(st)){
                ptrace(PTRACE_CONT, w, 0, (void*)(long)WSTOPSIG(st));
            }
        }
        if(hit_pid<0){ printf("NO HIT within %ds (nxssd did not call it).\n", timeout); }
        else {
            unsigned long which = (regs.ARM_pc==bp_vfs||regs.ARM_pc==(bp_vfs|1))?bp_vfs:bp_rpmb;
            printf("HIT %s on tid %d  pc=0x%lx\n", which==bp_vfs?"SSD_VFS_Operation":"SSD_RPMB_Operation", hit_pid, (unsigned long)regs.ARM_pc);
            printf("args: r0=0x%lx r1=0x%lx r2=0x%lx r3=0x%lx lr=0x%lx\n",
                   regs.ARM_r0, regs.ARM_r1, regs.ARM_r2, regs.ARM_r3, regs.ARM_lr);
            // dump request struct r0 (512B)
            unsigned char req[512];
            if(mem_read(pid, regs.ARM_r0, req, sizeof(req))==0){
                for(int i=0;i<512;i++){ if(i%16==0)printf("\nreq+%03x:",i); printf(" %02x", req[i]); }
                printf("\n");
            } else printf("could not read r0 struct\n");
        }
        // restore + detach
        ptrace(PTRACE_POKETEXT, pid, (void*)(bp_vfs&~3UL),  (void*)save_vfs);
        ptrace(PTRACE_POKETEXT, pid, (void*)(bp_rpmb&~3UL), (void*)save_rpmb);
        if(hit_pid>0){ ptrace(PTRACE_SETREGS, hit_pid, 0, &regs); }
        for(int i=0;i<nt;i++){ ptrace(PTRACE_DETACH, tids[i], 0, 0); }
        printf("detached, breakpoints restored.\n");
        return 0;
    }
    if(!strcmp(mode,"getdef")){
        // inject SSD_VFS_Get_Default_Settings(req_buf) into nxssd, dump the template
        int tids[256]; int nt=seize_all(pid,tids,256);
        printf("seized %d threads\n", nt);
        if(nt<=0){ printf("seize failed\n"); return 1; }
        ptrace(PTRACE_INTERRUPT, pid, 0, 0);
        int st; waitpid(pid,&st,__WALL);
        struct pt_regs saved; ptrace(PTRACE_GETREGS,pid,0,&saved);
        unsigned long new_sp = (saved.ARM_sp - 0x20000);
        unsigned long reqbuf = (saved.ARM_sp - 0x10000);
        printf("saved sp=0x%lx -> new_sp=0x%lx reqbuf=0x%lx\n",
               (unsigned long)saved.ARM_sp, new_sp, reqbuf);
        // zero the req buffer first (write via POKEDATA)
        for(unsigned long a=reqbuf; a<reqbuf+0x200; a+=4)
            ptrace(PTRACE_POKEDATA, pid, (void*)a, (void*)0);
        unsigned long fn = base + 0x4695; // SSD_VFS_Get_Default_Settings (thumb)
        printf("calling SSD_VFS_Get_Default_Settings(0x%lx) ...\n", reqbuf);
        unsigned long rc = call_remote(pid,&saved,fn, reqbuf,0,0,0, new_sp);
        printf("rc = 0x%lx\n", rc);
        unsigned char req[512];
        if(mem_read(pid, reqbuf, req, sizeof(req))==0){
            for(int i=0;i<512;i++){ if(i%16==0)printf("\nreq+%03x:",i); printf(" %02x", req[i]); }
            printf("\n");
        } else printf("could not read reqbuf\n");
        // restore + detach
        ptrace(PTRACE_SETREGS,pid,0,&saved);
        for(int i=0;i<nt;i++) ptrace(PTRACE_DETACH,tids[i],0,0);
        printf("restored + detached.\n");
        return 0;
    }
    if(!strcmp(mode,"rpmbread")){
        unsigned block = (argc>=3)?(unsigned)strtoul(argv[2],0,0):0;
        unsigned arg1  = (argc>=4)?(unsigned)strtoul(argv[3],0,0):1;
        // SEIZE ONLY the main thread: other threads MUST keep running so the
        // SAGE HSI response callback (on another nxssd thread) can fire.
        if(ptrace(PTRACE_SEIZE,pid,0,0)<0){ printf("SEIZE failed %s\n",strerror(errno)); return 1; }
        printf("seized main thread only; reading RPMB block %u (arg1=%u)\n", block, arg1);
        ptrace(PTRACE_INTERRUPT, pid, 0, 0);
        int st; waitpid(pid,&st,__WALL);
        struct pt_regs saved; ptrace(PTRACE_GETREGS,pid,0,&saved);
        unsigned long new_sp = (saved.ARM_sp - 0x20000);
        unsigned long reqbuf = (saved.ARM_sp - 0x10000);
        // build a JEDEC RPMB read-data-request frame (512 bytes, BE fields)
        unsigned char fr[512]; memset(fr,0,sizeof(fr));
        fr[0x1f8]=(block>>8)&0xff; fr[0x1f9]=block&0xff;   // address (BE)
        fr[0x1fa]=0x00;           fr[0x1fb]=0x01;           // block count = 1 (BE)
        fr[0x1fe]=0x00;           fr[0x1ff]=0x04;           // req/resp = 0x0004 read (BE)
        if(mem_write(pid, reqbuf, fr, 512)!=0){ printf("mem_write frame failed\n"); }
        unsigned long fn = base + 0x33a5; // SSD_RPMB_Operation (thumb)
        printf("inject SSD_RPMB_Operation(0x%lx, %u) ...\n", reqbuf, arg1);
        unsigned long rc = call_remote(pid,&saved,fn, reqbuf, arg1, 0,0, new_sp);
        printf("rc = 0x%lx\n", rc);
        // read back the frame
        if(mem_read(pid, reqbuf, fr, 512)==0){
            unsigned res = (fr[0x1fc]<<8)|fr[0x1fd];
            unsigned rr  = (fr[0x1fe]<<8)|fr[0x1ff];
            printf("Result=0x%04x ReqResp=0x%04x Addr=0x%04x\n", res, rr, (fr[0x1f8]<<8)|fr[0x1f9]);
            printf("DATA[256]:");
            for(int i=0;i<256;i++){ if(i%16==0)printf("\n +%03x:",i); printf(" %02x", fr[0xe4+i]); }
            printf("\n");
        } else printf("readback failed\n");
        ptrace(PTRACE_SETREGS,pid,0,&saved);
        ptrace(PTRACE_DETACH,pid,0,0);
        printf("restored + detached.\n");
        return 0;
    }
    if(!strcmp(mode,"rpmbcounter")){
        // reqresp=0x0002 read write counter; dump counter(+0x1f4) + result(+0x1fc)
        if(ptrace(PTRACE_SEIZE,pid,0,0)<0){ printf("SEIZE failed %s\n",strerror(errno)); return 1; }
        ptrace(PTRACE_INTERRUPT, pid, 0, 0);
        int st; waitpid(pid,&st,__WALL);
        struct pt_regs saved; ptrace(PTRACE_GETREGS,pid,0,&saved);
        unsigned long new_sp=(saved.ARM_sp-0x20000), reqbuf=(saved.ARM_sp-0x10000);
        unsigned char fr[512]; memset(fr,0,sizeof(fr));
        fr[0x1fe]=0x00; fr[0x1ff]=0x02; // reqresp=0x0002 (read write counter)
        mem_write(pid,reqbuf,fr,512);
        unsigned long rc=call_remote(pid,&saved,base+0x33a5, reqbuf,1,0,0,new_sp);
        printf("rc=0x%lx\n",rc);
        if(mem_read(pid,reqbuf,fr,512)==0){
            unsigned res=(fr[0x1fc]<<8)|fr[0x1fd];
            unsigned long ctr=((unsigned long)fr[0x1f4]<<24)|(fr[0x1f5]<<16)|(fr[0x1f6]<<8)|fr[0x1f7];
            printf("Result=0x%04x WriteCounter=0x%08lx  (frame+0x1f4..0x1f7)\n",res,ctr);
            printf("nonce/mac region +0x1e4:"); for(int i=0;i<32;i++) printf(" %02x",fr[0x1e4+i]); printf("\n");
        }
        ptrace(PTRACE_SETREGS,pid,0,&saved); ptrace(PTRACE_DETACH,pid,0,0);
        printf("restored.\n"); return 0;
    }
    if(!strcmp(mode,"rpmbwrite") || !strcmp(mode,"rpmbwrite2")){
        int primecounter = !strcmp(mode,"rpmbwrite2");
        unsigned block = (argc>=3)?(unsigned)strtoul(argv[2],0,0):2;
        unsigned patt  = (argc>=4)?(unsigned)strtoul(argv[3],0,0):0xAA;
        unsigned arg1  = (argc>=5)?(unsigned)strtoul(argv[4],0,0):1;
        if(ptrace(PTRACE_SEIZE,pid,0,0)<0){ printf("SEIZE failed %s\n",strerror(errno)); return 1; }
        printf("seized main; WRITING block %u pattern=0x%02x arg1=%u prime=%d\n", block, patt, arg1, primecounter);
        ptrace(PTRACE_INTERRUPT, pid, 0, 0);
        int st; waitpid(pid,&st,__WALL);
        struct pt_regs saved; ptrace(PTRACE_GETREGS,pid,0,&saved);
        unsigned long new_sp = (saved.ARM_sp - 0x20000);
        unsigned long reqbuf = (saved.ARM_sp - 0x10000);
        unsigned char fr[512];
        unsigned long ctr=0;
        if(primecounter){
            memset(fr,0,sizeof(fr)); fr[0x1fe]=0x00; fr[0x1ff]=0x02; // read counter first
            mem_write(pid,reqbuf,fr,512);
            call_remote(pid,&saved,base+0x33a5, reqbuf,1,0,0,new_sp);
            mem_read(pid,reqbuf,fr,512);
            ctr=((unsigned long)fr[0x1f4]<<24)|(fr[0x1f5]<<16)|(fr[0x1f6]<<8)|fr[0x1f7];
            printf("primed counter=0x%08lx result=0x%04x\n", ctr, (fr[0x1fc]<<8)|fr[0x1fd]);
        }
        memset(fr,0,sizeof(fr));
        for(int i=0;i<256;i++) fr[0xe4+i]=(unsigned char)patt;   // Data[256] = pattern
        fr[0x1f4]=(ctr>>24)&0xff; fr[0x1f5]=(ctr>>16)&0xff; fr[0x1f6]=(ctr>>8)&0xff; fr[0x1f7]=ctr&0xff; // write counter (BE)
        fr[0x1f8]=(block>>8)&0xff; fr[0x1f9]=block&0xff;         // address (BE)
        fr[0x1fa]=0x00;           fr[0x1fb]=0x01;                 // block count = 1 (BE)
        fr[0x1fe]=0x00;           fr[0x1ff]=0x03;                 // req/resp = 0x0003 write (BE)
        if(mem_write(pid, reqbuf, fr, 512)!=0){ printf("mem_write frame failed\n"); }
        printf("inject SSD_RPMB_Operation(0x%lx, %u) [WRITE] ...\n", reqbuf, arg1);
        unsigned long rc = call_remote(pid,&saved,base+0x33a5, reqbuf, arg1, 0,0, new_sp);
        printf("rc = 0x%lx\n", rc);
        if(mem_read(pid, reqbuf, fr, 512)==0){
            unsigned res = (fr[0x1fc]<<8)|fr[0x1fd];
            printf("Result=0x%04x Addr=0x%04x  (Result 0 = write OK)\n", res, (fr[0x1f8]<<8)|fr[0x1f9]);
        } else printf("readback failed\n");
        ptrace(PTRACE_SETREGS,pid,0,&saved);
        ptrace(PTRACE_DETACH,pid,0,0);
        printf("restored + detached.\n");
        return 0;
    }
    if(!strcmp(mode,"sageop")){
        /* Vendor cycle, read-only half: cmd 4 ("get operation") lets the TA
         * (SAGE) produce a signed RPMB frame in the shared buffer dword_7030.
         * We dump it and hand NO result back, so nothing reaches the eMMC and
         * the TA keeps the operation pending (as if the cycle never ran). */
        int tids[256]; int nt=seize_all(pid,tids,256);
        printf("seized %d threads\n", nt);
        if(nt<=0){ printf("seize failed\n"); return 1; }
        ptrace(PTRACE_INTERRUPT, pid, 0, 0);
        int st; waitpid(pid,&st,__WALL);
        struct pt_regs saved; ptrace(PTRACE_GETREGS,pid,0,&saved);
        unsigned long new_sp = (saved.ARM_sp - 0x20000);
        unsigned long ret_addr = new_sp - 0x100;
        unsigned long g     = base + 0x7000;  /* [0]=use_rpmb(u8) [+4]=arg [+0x10]=running [+0x20]=inited */
        unsigned long g24   = base + 0x7024;  /* consecutive-failure counter */
        unsigned long gbuf  = base + 0x7030;  /* dword_7030: shared frame buffer */
        unsigned int   buf[10];
        unsigned long  frames = 0;
        unsigned char  fr[512];
        unsigned int   ta_ret = 0;
        if(mem_read(pid, g, buf, sizeof(buf))==0){
            printf("dword_7000 block (pre):");
            for(int i=0;i<10;i++) printf(" +%x=%08x", i*4, buf[i]);
            printf("\n  use_rpmb=%u arg=%08x running=%u inited=%u\n",
                   ((unsigned char*)buf)[0], buf[1], ((unsigned char*)buf)[16], ((unsigned char*)buf)[32]);
        } else printf("could not read dword_7000 block\n");
        /* cmd 4: SSDTl_Operation(4, 0, &ret) */
        unsigned long rc_op = call_remote(pid,&saved, base+0x4209, 4, 0, ret_addr, 0, new_sp);
        mem_read(pid, ret_addr, &ta_ret, 4);
        printf("cmd4: rc=0x%08lx  TA_result=0x%x\n", rc_op, ta_ret);
        mem_read(pid, gbuf, &frames, 4);
        if(frames && mem_read(pid, frames, fr, 512)==0){
            int nz=0; for(int i=0;i<512;i++) nz += fr[i]!=0;
            printf("frame @0x%lx  nonzero_bytes=%d\n", frames, nz);
            for(int i=0;i<512;i++){ if(i%16==0)printf("\n  +%03x:",i); printf(" %02x", fr[i]); }
            printf("\n");
        } else printf("could not read shared frame (ptr=0x%lx)\n", frames);
        mem_read(pid, g, buf, sizeof(buf));
        printf("post-cmd4 dword_7000 block:");
        for(int i=0;i<10;i++) printf(" +%x=%08x", i*4, buf[i]);
        printf("\n  use_rpmb=%u arg=%08x running=%u inited=%u\n",
               ((unsigned char*)buf)[0], buf[1], ((unsigned char*)buf)[16], ((unsigned char*)buf)[32]);
        mem_read(pid, g24, &frames, 4);
        printf("failcnt=%u\n", (unsigned)frames);
        /* restore + detach; no cmd 5, no RPMB ioctl */
        ptrace(PTRACE_SETREGS,pid,0,&saved);
        for(int i=0;i<nt;i++) ptrace(PTRACE_DETACH,tids[i],0,0);
        printf("restored + detached.\n");
        return 0;
    }

    if(!strcmp(mode,"cmdscan")){
        /* Enumerate the SSD TA's command IDs: SSDTl_Operation(cmd, 0, &ret) for
         * every id the vendor lib never uses. Nothing is sent to the eMMC. Any
         * rc other than the framework's "invalid command" error is printed. */
        int tids[256]; int nt=seize_all(pid,tids,256);
        if(nt<=0){ printf("seize failed\n"); return 1; }
        ptrace(PTRACE_INTERRUPT, pid, 0, 0);
        int st; waitpid(pid,&st,__WALL);
        struct pt_regs saved; ptrace(PTRACE_GETREGS,pid,0,&saved);
        unsigned long new_sp = (saved.ARM_sp - 0x20000);
        unsigned long ret_addr = new_sp - 0x100;
        unsigned int   ta_ret = 0;
        unsigned char  sig_pre[16], sig_post[16];
        unsigned long  frames = 0;
        mem_read(pid, base+0x7030, &frames, 4);
        mem_read(pid, frames+0x1F4, sig_pre, 12);   /* wc/addr/blockcount */
        printf("frame sig pre :"); for(int i=0;i<12;i++) printf(" %02x", sig_pre[i]); printf("\n");
        int interesting = 0;
        for(unsigned cmd = 1; cmd < 256; cmd++){
            if(cmd == 4 || cmd == 5) continue;
            unsigned long rc = call_remote(pid,&saved, base+0x4209, cmd, 0, ret_addr, 0, new_sp);
            if(rc == (unsigned long)-1 || rc == (unsigned long)-2){ printf("cmd %u: CALL FAILED rc=%lu - stop\n", cmd, rc); break; }
            unsigned int r; mem_read(pid, ret_addr, &r, 4);
            /* cmd 1 = init with an all-zero/malformed container: only record. */
            if(rc != 0x01030001u && rc != 0x0103000Bu && rc != 0x01030002u){
                interesting++;
                printf("cmd %3u (0x%02x): rc=0x%08lx  TA_result=0x%x\n", cmd, cmd, rc, r);
            } else if(cmd < 12){
                printf("cmd %3u: rc=0x%08lx TA_result=0x%x (baseline)\n", cmd, rc, r);
            }
        }
        mem_read(pid, base+0x7030, &frames, 4);
        mem_read(pid, frames+0x1F4, sig_post, 12);
        printf("frame sig post:"); for(int i=0;i<12;i++) printf(" %02x", sig_post[i]); printf("\n");
        printf("cmdscan done, interesting=%d\n", interesting);
        ptrace(PTRACE_SETREGS,pid,0,&saved);
        for(int i=0;i<nt;i++) ptrace(PTRACE_DETACH,tids[i],0,0);
        printf("restored + detached.\n");
        return 0;
    }
    if(!strcmp(mode,"initprobe")){
        /* Re-initialise the SSD TA with chosen init parameters, building the
         * container exactly as SSDTl_P_Init does but calling
         * SRAI_Module_ProcessCommand directly (SSDTl_Operation cannot carry
         * the init params).  argv: rootkey legkey vkl mode   */
        unsigned rootkey = (argc>=3)?(unsigned)strtoul(argv[2],0,0):1;
        unsigned legkey  = (argc>=4)?(unsigned)strtoul(argv[3],0,0):0;
        unsigned vkl     = (argc>=5)?(unsigned)strtoul(argv[4],0,0):0;
        unsigned mode    = (argc>=6)?(unsigned)strtoul(argv[5],0,0):1;
        int tids[256]; int nt=seize_all(pid,tids,256);
        if(nt<=0){ printf("seize failed\n"); return 1; }
        ptrace(PTRACE_INTERRUPT, pid, 0, 0);
        int st; waitpid(pid,&st,__WALL);
        struct pt_regs saved; ptrace(PTRACE_GETREGS,pid,0,&saved);
        unsigned long new_sp = (saved.ARM_sp - 0x20000);
        unsigned long ret_addr = new_sp - 0x100;
        unsigned long g_handle = base + 0x702C;   /* dword_702C: SRAI module handle */
        unsigned long g_buf    = base + 0x7030;   /* dword_7030: shared frame buffer */
        unsigned long g_vklinf  = base + 0x7028;  /* dword_7028: VKL id */
        unsigned long handle=0, frames=0, vklinf=0;
        mem_read(pid, g_handle, &handle, 4);
        mem_read(pid, g_buf, &frames, 4);
        mem_read(pid, g_vklinf, &vklinf, 4);
        printf("handle=0x%lx frames=0x%lx VKLinfo=0x%lx\n", handle, frames, vklinf);
        /* SRAI_Container_Allocate() -> container, then fill as the lib does. */
        unsigned long cont = call_remote(pid,&saved, base+0x4c70, g_vklinf,0,0,0, new_sp); /* arg = &VKL info, as the lib */
        printf("SRAI_Container_Allocate -> 0x%lx\n", cont);
        if(!cont || cont==(unsigned long)-1){ goto initprobe_done; }
        unsigned int w[15];
        w[0]=1;                 /* cmd = init */
        w[1]=rootkey;          /* OTP rootkey slot index */
        w[2]=(rootkey==1)?legkey:0;
        w[3]=(mode==3)?(unsigned)vklinf:0;   /* VKL id (only used in VKL mode) */
        w[4]=mode;              /* 1 = standard, 3 = VKL */
        w[8]=0;
        w[12]=205312;           /* frames buffer size */
        w[14]=(unsigned)frames;
        if(mem_write(pid, cont, w, sizeof(w))!=0){ printf("container write failed\n"); goto initprobe_done; }
        unsigned long rc = call_remote(pid,&saved, base+0x4cb0, handle, 1, cont, 0, new_sp);
        unsigned int ta=0; mem_read(pid, cont+32, &ta, 4);
        printf("SRAI_Module_ProcessCommand(1) rc=0x%08lx  container[8](TA result)=0x%x\n", rc, ta);
        mem_read(pid, base+0x7020, &ta, 4);  /* byte_7020 inited */
        printf("inited byte = %u\n", ta & 0xff);
        unsigned long rc2 = call_remote(pid,&saved, base+0x4c90, cont,0,0,0, new_sp); /* SRAI_Container_Free */
        printf("SRAI_Container_Free rc=0x%lx\n", rc2);
initprobe_done:
        ptrace(PTRACE_SETREGS,pid,0,&saved);
        for(int i=0;i<nt;i++) ptrace(PTRACE_DETACH,tids[i],0,0);
        printf("restored + detached.\n");
        return 0;
    }
    if(!strcmp(mode,"bss")){
        /* Raw dump of the lib's .bss (vaddr 0x6ff0..0x70d8) to locate the
         * runtime globals (session ptr, VKL, module handle, frames buffer). */
        unsigned int w[56];
        if(mem_read(pid, base+0x6ff0, w, sizeof(w))!=0){ printf("bss read fail\n"); return 1; }
        for(int i=0;i<56;i++) printf("+%04x: %08x\n", 0x6ff0+i*4, w[i]);
        return 0;
    }
    printf("unknown mode %s\n", mode);
    return 1;
}
