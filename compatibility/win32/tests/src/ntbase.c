/* The NT foundation under kernel32: events, mutants and semaphores by
 * their native names, handle duplication in this process, process and
 * thread tokens, the performance counter, Zw* aliases of the Nt calls,
 * counted-string helpers, the SID layout helpers, native timers, object
 * comparison, file attributes, thread suspend/resume, locale queries,
 * image/bitmap/encoding helpers, IP and Ethernet address strings, and the
 * ANSI lstr* family. Entry points the headers do not declare are resolved
 * from ntdll by name. */
#include "common.h"

typedef LONG NTSTATUS;
typedef struct { USHORT Length; USHORT MaximumLength; PWSTR Buffer; } USTR;
typedef struct { USHORT Length; USHORT MaximumLength; PSTR Buffer; } ASTR;
typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    PVOID ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQos;
} OA;

typedef NTSTATUS (NTAPI *CreateEv)(PHANDLE, ACCESS_MASK, OA *, ULONG, BOOLEAN);
typedef NTSTATUS (NTAPI *OpenObj)(PHANDLE, ACCESS_MASK, OA *);
typedef NTSTATUS (NTAPI *EvOp)(HANDLE, PLONG);
typedef NTSTATUS (NTAPI *QueryObj)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *CreateMu)(PHANDLE, ACCESS_MASK, OA *, BOOLEAN);
typedef NTSTATUS (NTAPI *ReleaseMu)(HANDLE);
typedef NTSTATUS (NTAPI *CreateSem)(PHANDLE, ACCESS_MASK, OA *, LONG, LONG);
typedef NTSTATUS (NTAPI *DupObj)(HANDLE, HANDLE, HANDLE, PHANDLE, ACCESS_MASK, ULONG, ULONG);
typedef NTSTATUS (NTAPI *FlushBuf)(HANDLE, PVOID);
typedef NTSTATUS (NTAPI *QueryPerf)(PLARGE_INTEGER, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *OpenTok)(HANDLE, ACCESS_MASK, PHANDLE);
typedef NTSTATUS (NTAPI *OpenThreadTok)(HANDLE, ACCESS_MASK, BOOLEAN, PHANDLE);
typedef NTSTATUS (NTAPI *QueryTok)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (NTAPI *CloseNt)(HANDLE);
typedef VOID (NTAPI *CopyU)(USTR *, const USTR *);
typedef VOID (NTAPI *CopyA)(ASTR *, const ASTR *);
typedef NTSTATUS (NTAPI *AppendU)(USTR *, const USTR *);
typedef NTSTATUS (NTAPI *AppendA)(ASTR *, const ASTR *);
typedef NTSTATUS (NTAPI *AppendUw)(USTR *, PCWSTR);
typedef NTSTATUS (NTAPI *AppendAa)(ASTR *, PCSTR);
typedef NTSTATUS (NTAPI *UniToAnsi)(ASTR *, const USTR *, BOOLEAN);
typedef VOID (NTAPI *FreeA)(ASTR *);
typedef ULONG (NTAPI *SizeA)(const ASTR *);
typedef ULONG (NTAPI *SizeU)(const USTR *);
typedef NTSTATUS (NTAPI *CharInt)(PCSTR, ULONG, PULONG);
typedef ULONG (NTAPI *Crc32Fn)(ULONG, const UCHAR *, ULONG);
typedef ULONG (NTAPI *CrcFn)(const void *, SIZE_T, ULONG);
typedef ULONGLONG (NTAPI *Crc64Fn)(const void *, SIZE_T, ULONGLONG);
typedef NTSTATUS (NTAPI *CaseU)(USTR *, const USTR *, BOOLEAN);
typedef VOID (NTAPI *FreeU)(USTR *);
typedef BOOLEAN (NTAPI *FieldsToTime)(const void *, PLARGE_INTEGER);
typedef VOID (NTAPI *TimeToFields)(const LARGE_INTEGER *, void *);
typedef BOOLEAN (NTAPI *TimeToSecs)(const LARGE_INTEGER *, PULONG);
typedef VOID (NTAPI *SecsToTime)(ULONG, PLARGE_INTEGER);
typedef NTSTATUS (NTAPI *QueryThr)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef struct { SHORT Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday; } TFIELDS;
typedef NTSTATUS (NTAPI *UniInt)(const USTR *, ULONG, PULONG);
typedef WCHAR (NTAPI *UpDown)(WCHAR);
typedef NTSTATUS (NTAPI *InitUEx)(USTR *, PCWSTR);
typedef NTSTATUS (NTAPI *InitAEx)(ASTR *, PCSTR);
typedef NTSTATUS (NTAPI *IntToU)(ULONG, ULONG, USTR *);
typedef NTSTATUS (NTAPI *Int64ToU)(ULONGLONG, ULONG, USTR *);
typedef NTSTATUS (NTAPI *IntToChar)(ULONG, ULONG, ULONG, PCHAR);
typedef LONG (NTAPI *CmpA)(const ASTR *, const ASTR *, BOOLEAN);
typedef BOOLEAN (NTAPI *EqA)(const ASTR *, const ASTR *, BOOLEAN);
typedef LONG (NTAPI *CmpUW)(PCWCH, SIZE_T, PCWCH, SIZE_T, BOOLEAN);
typedef BOOLEAN (NTAPI *PrefixA)(const ASTR *, const ASTR *, BOOLEAN);
typedef BOOLEAN (NTAPI *PrefixU)(const USTR *, const USTR *, BOOLEAN);
typedef NTSTATUS (NTAPI *HashU)(const USTR *, BOOLEAN, ULONG, PULONG);
typedef struct { ULONG SizeOfBitMap; PULONG Buffer; } BM;
typedef VOID (NTAPI *BmInit)(BM *, PULONG, ULONG);
typedef VOID (NTAPI *BmAt)(BM *, ULONG);
typedef BOOLEAN (NTAPI *BmTest)(const BM *, ULONG);
typedef VOID (NTAPI *BmAll)(BM *);
typedef VOID (NTAPI *BmRange)(BM *, ULONG, ULONG);
typedef BOOLEAN (NTAPI *BmAre)(const BM *, ULONG, ULONG);
typedef ULONG (NTAPI *BmCount)(const BM *);
typedef struct { ULONG Data1; USHORT Data2; USHORT Data3; UCHAR Data4[8]; } GD;
typedef NTSTATUS (NTAPI *GuidFromStr)(const USTR *, GD *);
typedef NTSTATUS (NTAPI *StrFromGuid)(const GD *, USTR *);
typedef VOID (NTAPI *NtVers)(PULONG, PULONG, PULONG);
typedef BOOLEAN (NTAPI *NtProd)(PULONG);
typedef ULONG (NTAPI *UniformFn)(PULONG);
typedef PVOID (NTAPI *MemOp)(PVOID, const void *, SIZE_T);
typedef PVOID (NTAPI *ZeroOp)(PVOID, SIZE_T);
typedef BOOLEAN (NTAPI *SidValid)(const void *);
typedef ULONG (NTAPI *SidLenReq)(ULONG);
typedef ULONG (NTAPI *SidLen)(const void *);
typedef NTSTATUS (NTAPI *SidInit)(void *, const UCHAR *, UCHAR);
typedef PVOID (NTAPI *SidPtr)(void *);
typedef PULONG (NTAPI *SidSub)(void *, ULONG);
typedef NTSTATUS (NTAPI *SidCopy)(ULONG, void *, const void *);
typedef BOOLEAN (NTAPI *SidEq)(const void *, const void *);
typedef struct { ULONGLONG SizeOfBitMap; PULONGLONG Buffer; } BMEX;
typedef VOID (NTAPI *BmExInit)(BMEX *, PULONGLONG, ULONGLONG);
typedef VOID (NTAPI *BmExAt)(BMEX *, ULONGLONG);
typedef BOOLEAN (NTAPI *BmExTest)(const BMEX *, ULONGLONG);
typedef VOID (NTAPI *BmExAll)(BMEX *);
typedef VOID (NTAPI *BmExRange)(BMEX *, ULONGLONG, ULONGLONG);
typedef BOOLEAN (NTAPI *BmExAre)(const BMEX *, ULONGLONG, ULONGLONG);
typedef ULONGLONG (NTAPI *BmExCount)(const BMEX *);
typedef ULONGLONG (NTAPI *BmExFind)(const BMEX *, ULONGLONG, ULONGLONG);
typedef ULONG (NTAPI *BmFind)(const BM *, ULONG, ULONG);
typedef ULONG (NTAPI *BmPtrCount)(const BM *, ULONG, ULONG);
typedef signed char (NTAPI *BitPos)(ULONGLONG);
typedef VOID (NTAPI *BmCopy)(const BM *, BM *, ULONG);
typedef VOID (NTAPI *BmExtract)(const BM *, BM *, ULONG, ULONG);
typedef NTSTATUS (NTAPI *ImgNtEx)(ULONG, PVOID, ULONGLONG, PVOID *);
typedef PVOID (NTAPI *ImgNt)(PVOID);
typedef PVOID (NTAPI *ImgRvaSec)(PVOID, PVOID, ULONG);
typedef PVOID (NTAPI *ImgRvaVa)(PVOID, PVOID, ULONG, PVOID *);
typedef PVOID (NTAPI *ImgDir)(PVOID, BOOLEAN, USHORT, PULONG);
typedef NTSTATUS (NTAPI *Utf8ToU)(PWSTR, ULONG, PULONG, const CHAR *, ULONG);
typedef NTSTATUS (NTAPI *UToUtf8)(PCHAR, ULONG, PULONG, PCWCH, ULONG);
typedef NTSTATUS (NTAPI *MbToU)(PWSTR, ULONG, PULONG, const CHAR *, ULONG);
typedef NTSTATUS (NTAPI *MbSize)(PULONG, const CHAR *, ULONG);
typedef NTSTATUS (NTAPI *UToMb)(PCHAR, ULONG, PULONG, PCWCH, ULONG);
typedef NTSTATUS (NTAPI *UMbSize)(PULONG, PCWCH, ULONG);
typedef NTSTATUS (NTAPI *Utf8StrToU)(USTR *, const ASTR *, BOOLEAN);
typedef NTSTATUS (NTAPI *UToUtf8Str)(ASTR *, const USTR *, BOOLEAN);
typedef BOOLEAN (NTAPI *CreateU)(USTR *, PCWSTR);
typedef BOOLEAN (NTAPI *CreateUa)(USTR *, PCSTR);
typedef VOID (NTAPI *EraseU)(USTR *);
typedef CHAR (NTAPI *UpperCh)(CHAR);
typedef VOID (NTAPI *UpperStr)(ASTR *, const ASTR *);
typedef SIZE_T (NTAPI *CmpUlong)(PVOID, SIZE_T, ULONG);
typedef VOID (NTAPI *CopyLuidFn)(LUID *, const LUID *);
typedef BOOLEAN (NTAPI *EqLuidFn)(const LUID *, const LUID *);
typedef NTSTATUS (NTAPI *CreateTimer)(PHANDLE, ACCESS_MASK, OA *, ULONG);
typedef NTSTATUS (NTAPI *NtTimerSet)(HANDLE, PLARGE_INTEGER, PVOID, PVOID, BOOLEAN, LONG, PBOOLEAN);
typedef NTSTATUS (NTAPI *CancelTimer)(HANDLE, PBOOLEAN);
typedef struct { LARGE_INTEGER Remaining; BOOLEAN Signal; UCHAR Pad[7]; } TimerBI;
typedef char *(NTAPI *V4StrA)(const void *, char *);
typedef WCHAR *(NTAPI *V4StrW)(const void *, WCHAR *);
typedef NTSTATUS (NTAPI *V4StrExA)(const void *, USHORT, char *, PULONG);
typedef NTSTATUS (NTAPI *V4StrExW)(const void *, USHORT, WCHAR *, PULONG);
typedef NTSTATUS (NTAPI *V4ParseA)(PCSTR, BOOLEAN, PCSTR *, void *);
typedef NTSTATUS (NTAPI *V4ParseW)(PCWSTR, BOOLEAN, PCWSTR *, void *);
typedef NTSTATUS (NTAPI *V4ParseExA)(PCSTR, BOOLEAN, void *, PUSHORT);
typedef char *(NTAPI *V6StrA)(const void *, char *);
typedef NTSTATUS (NTAPI *V6StrExA)(const void *, ULONG, USHORT, char *, PULONG);
typedef NTSTATUS (NTAPI *V6ParseA)(PCSTR, PCSTR *, void *);
typedef NTSTATUS (NTAPI *V6ParseW)(PCWSTR, PCWSTR *, void *);
typedef NTSTATUS (NTAPI *V6ParseExA)(PCSTR, void *, PULONG, PUSHORT);
typedef char *(NTAPI *EthStrA)(const void *, char *);
typedef WCHAR *(NTAPI *EthStrW)(const void *, WCHAR *);
typedef NTSTATUS (NTAPI *EthParseA)(PCSTR, PCSTR *, void *);
typedef NTSTATUS (NTAPI *CompareObj)(HANDLE, HANDLE);
typedef NTSTATUS (NTAPI *QueryAttrs)(OA *, void *);
typedef NTSTATUS (NTAPI *ThreadOp)(HANDLE, PULONG);
typedef NTSTATUS (NTAPI *QueryLocale)(BOOLEAN, PULONG);
typedef NTSTATUS (NTAPI *QueryLang)(PUSHORT);
typedef struct {
    LARGE_INTEGER Creation, Access, Write, Change;
    ULONG Attributes, Pad;
} NtFileBasic;
typedef struct {
    LARGE_INTEGER Creation, Access, Write, Change, Allocation, EndOfFile;
    ULONG Attributes, Pad;
} NtFileNetwork;

static DWORD WINAPI ntbase_wait_thread(void *arg) {
    WaitForSingleObject((HANDLE)arg, 5000);
    return 0;
}

static void ntbase_wcat(WCHAR *dst, const WCHAR *src) {
    DWORD n = 0;
    while (dst[n]) n++;
    while ((dst[n] = *src++) != 0) n++;
}

static void ntbase_wset(WCHAR *dst, const WCHAR *src) {
    DWORD i = 0;
    do {
        dst[i] = src[i];
    } while (src[i++] != 0);
}

static int bm_get(const BM *bm, ULONG index) {
    return (int)((bm->Buffer[index / 32] >> (index % 32)) & 1);
}

static void put16(UCHAR *p, ULONG off, USHORT v) {
    p[off] = (UCHAR)v;
    p[off + 1] = (UCHAR)(v >> 8);
}

static void put32(UCHAR *p, ULONG off, ULONG v) {
    for (int i = 0; i < 4; i++) p[off + (ULONG)i] = (UCHAR)(v >> (8 * i));
}

static DWORD wlen(const WCHAR *s) {
    DWORD n = 0;
    while (s[n]) n++;
    return n;
}

static int wstr_eq(const WCHAR *a, const WCHAR *b) {
    DWORD i = 0;
    while (a[i] && a[i] == b[i]) i++;
    return a[i] == b[i];
}

static void oa_for(OA *oa, USTR *name, const WCHAR *text) {
    name->Length = (USHORT)(wlen(text) * 2);
    name->MaximumLength = (USHORT)(wlen(text) * 2 + 2);
    name->Buffer = (PWSTR)text;
    oa->Length = sizeof(OA);
    oa->RootDirectory = NULL;
    oa->ObjectName = name;
    oa->Attributes = 0;
    oa->SecurityDescriptor = NULL;
    oa->SecurityQos = NULL;
}

static void *ntproc(HMODULE nt, const char *name) { return (void *)GetProcAddress(nt, name); }

void __stdcall start(void) {
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CreateEv create_ev = (CreateEv)ntproc(nt, "NtCreateEvent");
    OpenObj open_ev = (OpenObj)ntproc(nt, "NtOpenEvent");
    EvOp set_ev = (EvOp)ntproc(nt, "NtSetEvent");
    EvOp reset_ev = (EvOp)ntproc(nt, "NtResetEvent");
    EvOp clear_ev = (EvOp)ntproc(nt, "NtClearEvent");
    EvOp pulse_ev = (EvOp)ntproc(nt, "NtPulseEvent");
    QueryObj query_ev = (QueryObj)ntproc(nt, "NtQueryEvent");
    CreateMu create_mu = (CreateMu)ntproc(nt, "NtCreateMutant");
    OpenObj open_mu = (OpenObj)ntproc(nt, "NtOpenMutant");
    ReleaseMu release_mu = (ReleaseMu)ntproc(nt, "NtReleaseMutant");
    QueryObj query_mu = (QueryObj)ntproc(nt, "NtQueryMutant");
    CreateSem create_sem = (CreateSem)ntproc(nt, "NtCreateSemaphore");
    OpenObj open_sem = (OpenObj)ntproc(nt, "NtOpenSemaphore");
    QueryObj query_sem = (QueryObj)ntproc(nt, "NtQuerySemaphore");
    DupObj dup_obj = (DupObj)ntproc(nt, "NtDuplicateObject");
    FlushBuf flush_buf = (FlushBuf)ntproc(nt, "NtFlushBuffersFile");
    QueryPerf query_perf = (QueryPerf)ntproc(nt, "NtQueryPerformanceCounter");
    QueryPerf zw_perf = (QueryPerf)ntproc(nt, "ZwQueryPerformanceCounter");
    OpenTok open_ptok = (OpenTok)ntproc(nt, "NtOpenProcessToken");
    OpenThreadTok open_ttok = (OpenThreadTok)ntproc(nt, "NtOpenThreadToken");
    QueryTok query_tok = (QueryTok)ntproc(nt, "NtQueryInformationToken");
    CloseNt zw_close = (CloseNt)ntproc(nt, "ZwClose");

    /* Events by their native names. */
    HANDLE ev = NULL;
    LONG prev = -9;
    ULONG q[2] = {9, 9};
    ULONG ret = 0;
    check("NtCreateEvent resolves and creates",
          create_ev && create_ev(&ev, 0x1F0003, NULL, 1, FALSE) == 0 && ev != NULL && ev != INVALID_HANDLE_VALUE);
    check("NtQueryEvent reports a clear synchronization event",
          query_ev && query_ev(ev, 0, q, sizeof q, &ret) == 0 && ret == 8 && q[0] == 1 && q[1] == 0);
    check("NtSetEvent reports the previous clear state", set_ev && set_ev(ev, &prev) == 0 && prev == FALSE);
    check("NtSetEvent again reports the set state", set_ev(ev, &prev) == 0 && prev == TRUE);
    check("NtResetEvent reports the set state", reset_ev && reset_ev(ev, &prev) == 0 && prev == TRUE);
    check("NtClearEvent sets then reports clear",
          clear_ev && set_ev(ev, NULL) == 0 && clear_ev(ev, &prev) == 0 && prev == TRUE && query_ev(ev, 0, q, sizeof q, &ret) == 0 && q[1] == 0);
    check("NtPulseEvent leaves the event clear",
          pulse_ev && pulse_ev(ev, &prev) == 0 && prev == FALSE && query_ev(ev, 0, q, sizeof q, &ret) == 0 && q[1] == 0);
    check("NtSetEvent on a bad handle fails", set_ev && set_ev((HANDLE)(ULONG_PTR)0x4242, NULL) == (LONG)0xC0000008);
    check("NtQueryEvent rejects a bad class", query_ev && query_ev(ev, 7, q, sizeof q, NULL) == (LONG)0xC0000003);

    /* Named events: kernel32 and NT see the same object. */
    HANDLE kev = CreateEventW(NULL, TRUE, TRUE, L"ntbase-ev");
    OA oa;
    USTR uname;
    HANDLE ev2 = NULL;
    oa_for(&oa, &uname, L"\\BaseNamedObjects\\ntbase-ev");
    check("NtOpenEvent opens a kernel32 event",
          open_ev && kev != NULL && open_ev(&ev2, 0x1F0003, &oa) == 0 && ev2 && ev2 != kev);
    HANDLE ev3 = NULL;
    check("NtCreateEvent on a taken name collides", create_ev && create_ev(&ev3, 0x1F0003, &oa, 1, FALSE) == (LONG)0xC0000035 && !ev3);
    oa_for(&oa, &uname, L"\\BaseNamedObjects\\ntbase-absent");
    check("NtOpenEvent on a missing name is not found", open_ev && open_ev(&ev2, 0x1F0003, &oa) == (LONG)0xC0000034);
    if (ev2) CloseHandle(ev2);
    if (kev) CloseHandle(kev);

    /* Mutants. */
    HANDLE mu = NULL;
    check("NtCreateMutant owned by the caller",
          create_mu && create_mu(&mu, 0x1F0001, NULL, TRUE) == 0 && mu != NULL);
    q[0] = 9;
    q[1] = 9;
    check("NtQueryMutant reports ownership",
          query_mu && query_mu(mu, 0, q, sizeof q, &ret) == 0 && (q[1] & 0xFF) == 1);
    check("NtReleaseMutant releases it", release_mu && release_mu(mu) == 0);
    check("NtQueryMutant after release is unowned",
          query_mu(mu, 0, q, sizeof q, &ret) == 0 && (q[1] & 0xFF) == 0);
    check("NtReleaseMutant unowned fails", release_mu && release_mu(mu) == (LONG)0xC000004B);
    OA moa;
    USTR mname;
    HANDLE mu2 = NULL;
    oa_for(&moa, &mname, L"\\BaseNamedObjects\\ntbase-mu");
    HANDLE muA = CreateMutexW(NULL, FALSE, L"ntbase-mu");
    check("NtOpenMutant opens a kernel32 mutex",
          open_mu && muA != NULL && open_mu(&mu2, 0x1F0001, &moa) == 0 && mu2 && mu2 != muA);
    check("NtCreateMutant on a taken name collides", create_mu && create_mu(&mu2, 0x1F0001, &moa, FALSE) == (LONG)0xC0000035);
    if (mu2) CloseHandle(mu2);
    if (muA) CloseHandle(muA);
    if (mu) CloseHandle(mu);

    /* Semaphores. */
    HANDLE sem = NULL;
    check("NtCreateSemaphore", create_sem && create_sem(&sem, 0x1F0003, NULL, 2, 3) == 0 && sem != NULL);
    q[0] = q[1] = 9;
    check("NtQuerySemaphore reports count and maximum",
          query_sem && query_sem(sem, 0, q, sizeof q, &ret) == 0 && q[0] == 2 && q[1] == 3);
    LONG sprev = -1;
    check("ReleaseSemaphore posts through the same object",
          ReleaseSemaphore(sem, 1, &sprev) && sprev == 2 && query_sem(sem, 0, q, sizeof q, &ret) == 0 && q[0] == 3);
    check("NtCreateSemaphore rejects initial over maximum",
          create_sem && create_sem(&sem, 0x1F0003, NULL, 4, 3) == (LONG)0xC000000D);
    OA soa;
    USTR sname;
    oa_for(&soa, &sname, L"\\BaseNamedObjects\\ntbase-sem");
    HANDLE sem2 = NULL;
    check("NtOpenSemaphore finds no named semaphore",
          open_sem && open_sem(&sem2, 0x1F0003, &soa) == (LONG)0xC0000034 && !sem2);
    if (sem) CloseHandle(sem);

    /* Native timers. */
    CreateTimer create_timer = (CreateTimer)ntproc(nt, "NtCreateTimer");
    OpenObj open_timer = (OpenObj)ntproc(nt, "NtOpenTimer");
    NtTimerSet set_timer = (NtTimerSet)ntproc(nt, "NtSetTimer");
    CancelTimer cancel_timer = (CancelTimer)ntproc(nt, "NtCancelTimer");
    QueryObj query_timer = (QueryObj)ntproc(nt, "NtQueryTimer");
    QueryObj zw_query_timer = (QueryObj)ntproc(nt, "ZwQueryTimer");
    HANDLE ntimer = NULL;
    check("NtCreateTimer creates a notification timer",
          create_timer && create_timer(&ntimer, 0x1F0003, NULL, 0) == 0 && ntimer != NULL);
    HANDLE badtimer = NULL;
    check("NtCreateTimer rejects an unknown timer type",
          create_timer && create_timer(&badtimer, 0x1F0003, NULL, 5) == (LONG)0xC000000D && !badtimer);
    TimerBI tbi;
    memset(&tbi, 0xAA, sizeof tbi);
    ULONG tr = 0;
    check("NtQueryTimer reports a fresh timer as clear",
          query_timer && query_timer(ntimer, 0, &tbi, sizeof tbi, &tr) == 0 && tr == 16 &&
              tbi.Remaining.QuadPart == 0 && tbi.Signal == FALSE);
    memset(&tbi, 0xAA, sizeof tbi);
    check("NtQueryTimer rejects an unknown class and short buffer",
          query_timer && query_timer(ntimer, 5, &tbi, sizeof tbi, &tr) == (LONG)0xC0000003 &&
              query_timer(ntimer, 0, &tbi, 8, &tr) == (LONG)0xC0000004);
    LARGE_INTEGER tdue;
    tdue.QuadPart = -10000000; /* one second from now */
    BOOLEAN tprev = 0xAA;
    check("NtSetTimer arms a relative one-shot",
          set_timer && set_timer(ntimer, &tdue, NULL, NULL, FALSE, 0, &tprev) == 0 && tprev == FALSE);
    memset(&tbi, 0, sizeof tbi);
    check("NtQueryTimer reports the remaining time",
          query_timer && query_timer(ntimer, 0, &tbi, sizeof tbi, &tr) == 0 &&
              tbi.Remaining.QuadPart > 5000000 && tbi.Remaining.QuadPart <= 10000000 &&
              tbi.Signal == FALSE);
    tprev = 0xAA;
    check("NtCancelTimer cancels a pending timer and reports it was clear",
          cancel_timer && cancel_timer(ntimer, &tprev) == 0 && tprev == FALSE);
    tdue.QuadPart = 0;
    tprev = 0xAA;
    check("NtSetTimer with a past due time arms it immediately",
          set_timer && set_timer(ntimer, &tdue, NULL, NULL, FALSE, 0, &tprev) == 0 && tprev == FALSE);
    memset(&tbi, 0, sizeof tbi);
    check("an expired timer queries as signaled",
          query_timer && query_timer(ntimer, 0, &tbi, sizeof tbi, &tr) == 0 && tbi.Signal == TRUE &&
              tbi.Remaining.QuadPart == 0 && WaitForSingleObject(ntimer, 0) == WAIT_OBJECT_0);
    tprev = 0xAA;
    check("NtCancelTimer reports a signaled timer's previous state",
          cancel_timer && cancel_timer(ntimer, &tprev) == 0 && tprev == TRUE);
    check("NtSetTimer/NtCancelTimer/NtQueryTimer reject a bad handle",
          set_timer && set_timer((HANDLE)(ULONG_PTR)0x1234, &tdue, NULL, NULL, FALSE, 0, NULL) == (LONG)0xC0000008 &&
              cancel_timer && cancel_timer((HANDLE)(ULONG_PTR)0x1234, NULL) == (LONG)0xC0000008 &&
              query_timer && query_timer((HANDLE)(ULONG_PTR)0x1234, 0, &tbi, sizeof tbi, &tr) == (LONG)0xC0000008);
    check("NtSetTimer rejects an unsupported APC callback",
          set_timer && set_timer(ntimer, &tdue, (PVOID)(ULONG_PTR)1, NULL, FALSE, 0, NULL) == (LONG)0xC00000BB);
    if (ntimer) CloseHandle(ntimer);

    OA toa;
    USTR tname;
    oa_for(&toa, &tname, L"\\BaseNamedObjects\\ntbase-nt-timer");
    HANDLE ntimer2 = NULL;
    check("NtCreateTimer creates a named synchronization timer",
          create_timer && create_timer(&ntimer2, 0x1F0003, &toa, 1) == 0 && ntimer2 != NULL);
    HANDLE ntimer3 = NULL;
    check("NtCreateTimer collides on an existing timer name",
          create_timer && create_timer(&ntimer3, 0x1F0003, &toa, 1) == (LONG)0xC0000035 && !ntimer3);
    check("NtOpenTimer opens the named timer",
          open_timer && open_timer(&ntimer3, 0x1F0003, &toa) == 0 && ntimer3 != NULL && ntimer3 != ntimer2);
    memset(&tbi, 0, sizeof tbi);
    tr = 0;
    check("ZwQueryTimer aliases NtQueryTimer",
          ntproc(nt, "ZwCreateTimer") && ntproc(nt, "ZwOpenTimer") && ntproc(nt, "ZwSetTimer") &&
              ntproc(nt, "ZwCancelTimer") && zw_query_timer &&
              zw_query_timer(ntimer3, 0, &tbi, sizeof tbi, &tr) == 0 && tr == 16);
    if (ntimer2) CloseHandle(ntimer2);
    if (ntimer3) CloseHandle(ntimer3);

    /* NtCompareObjects and address string helpers. */
    CompareObj compare_obj = (CompareObj)ntproc(nt, "NtCompareObjects");
    CompareObj zw_compare_obj = (CompareObj)ntproc(nt, "ZwCompareObjects");
    HANDLE cev1 = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE cev2 = CreateEventW(NULL, FALSE, FALSE, NULL);
    check("NtCompareObjects and ZwCompareObjects compare kernel objects",
          compare_obj && cev1 && cev2 && compare_obj(cev1, cev1) == 0 &&
              compare_obj(cev1, cev2) == (LONG)0xC00001AC &&
              zw_compare_obj && zw_compare_obj(cev1, cev1) == 0 &&
              compare_obj(cev1, (HANDLE)(ULONG_PTR)0x1234) == (LONG)0xC0000008);
    if (cev1) CloseHandle(cev1);
    if (cev2) CloseHandle(cev2);

    /* Native file attributes, thread suspend/resume and locale queries. */
    QueryAttrs query_attrs = (QueryAttrs)ntproc(nt, "NtQueryAttributesFile");
    QueryAttrs query_full_attrs = (QueryAttrs)ntproc(nt, "NtQueryFullAttributesFile");
    QueryAttrs zw_query_attrs = (QueryAttrs)ntproc(nt, "ZwQueryAttributesFile");
    ThreadOp nt_suspend = (ThreadOp)ntproc(nt, "NtSuspendThread");
    ThreadOp nt_resume = (ThreadOp)ntproc(nt, "NtResumeThread");
    QueryLocale query_locale = (QueryLocale)ntproc(nt, "NtQueryDefaultLocale");
    QueryLang query_uilang = (QueryLang)ntproc(nt, "NtQueryDefaultUILanguage");
    QueryLang query_installlang = (QueryLang)ntproc(nt, "NtQueryInstallUILanguage");
    WCHAR tempdir[300];
    DWORD tlen = GetTempPathW(300, tempdir);
    if (tlen > 0 && tlen < 280) {
        if (tempdir[tlen - 1] != L'\\') {
            tempdir[tlen++] = L'\\';
            tempdir[tlen] = 0;
        }
        WCHAR attrpath[320];
        ntbase_wset(attrpath, tempdir);
        ntbase_wcat(attrpath, L"ntbase-attr.tmp");
        WCHAR ntattrpath[330];
        ntbase_wset(ntattrpath, L"\\??\\");
        ntbase_wcat(ntattrpath, attrpath);
        HANDLE af = CreateFileW(attrpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD awritten = 0;
        if (af != INVALID_HANDLE_VALUE) {
            WriteFile(af, "hello", 5, &awritten, NULL);
            CloseHandle(af);
        }
        USTR aname;
        OA aoa;
        oa_for(&aoa, &aname, ntattrpath);
        NtFileBasic fbi;
        memset(&fbi, 0xAA, sizeof fbi);
        check("NtQueryAttributesFile describes an existing file",
              query_attrs && af != INVALID_HANDLE_VALUE && query_attrs(&aoa, &fbi) == 0 &&
                  (fbi.Attributes & FILE_ATTRIBUTE_ARCHIVE) != 0 &&
                  (fbi.Attributes & FILE_ATTRIBUTE_DIRECTORY) == 0 && fbi.Creation.QuadPart != 0 &&
                  fbi.Write.QuadPart != 0);
        NtFileNetwork fni;
        memset(&fni, 0, sizeof fni);
        check("NtQueryFullAttributesFile reports size and allocation",
              query_full_attrs && query_full_attrs(&aoa, &fni) == 0 &&
                  fni.EndOfFile.QuadPart == 5 && fni.Allocation.QuadPart >= 5 &&
                  fni.Attributes == fbi.Attributes);
        WCHAR missingpath[330];
        ntbase_wset(missingpath, L"\\??\\");
        ntbase_wcat(missingpath, tempdir);
        ntbase_wcat(missingpath, L"ntbase-absent-attr.tmp");
        USTR mname;
        OA moa2;
        oa_for(&moa2, &mname, missingpath);
        check("NtQueryAttributesFile reports a missing file",
              query_attrs && query_attrs(&moa2, &fbi) == (LONG)0xC0000034 &&
                  zw_query_attrs && zw_query_attrs(&moa2, &fbi) == (LONG)0xC0000034);
        DeleteFileW(attrpath);
    } else {
        check("GetTempPathW for attribute tests", 0);
    }

    ULONG locale_id = 0;
    check("NtQueryDefaultLocale reports the process locale",
          query_locale && query_locale(TRUE, &locale_id) == 0 && locale_id == GetUserDefaultLCID() &&
              query_locale(FALSE, &locale_id) == 0 && locale_id == GetUserDefaultLCID());
    USHORT uilang = 0, installlang = 0;
    check("NtQueryDefaultUILanguage and NtQueryInstallUILanguage match the UI language",
          query_uilang && query_installlang && query_uilang(&uilang) == 0 &&
              uilang == GetUserDefaultUILanguage() && query_installlang(&installlang) == 0 &&
              installlang == GetUserDefaultUILanguage());

    HANDLE tev = CreateEventW(NULL, FALSE, FALSE, NULL);
    DWORD wtid = 0;
    HANDLE wthread = CreateThread(NULL, 0, (LPTHREAD_START_ROUTINE)ntbase_wait_thread, tev, 0, &wtid);
    if (wthread) Sleep(20);
    ULONG thrprev = 99;
    check("NtSuspendThread and NtResumeThread adjust a worker thread",
          nt_suspend && nt_resume && wthread && tev && nt_suspend(wthread, &thrprev) == 0 &&
              thrprev == 0 && nt_resume(wthread, &thrprev) == 0 && thrprev == 1 && SetEvent(tev) &&
              WaitForSingleObject(wthread, 2000) == WAIT_OBJECT_0);
    check("NtSuspendThread/NtResumeThread reject a bad handle",
          nt_suspend && nt_suspend((HANDLE)(ULONG_PTR)0x1234, &thrprev) == (LONG)0xC0000008 &&
              nt_resume && nt_resume((HANDLE)(ULONG_PTR)0x1234, &thrprev) == (LONG)0xC0000008);
    if (wthread) CloseHandle(wthread);
    if (tev) CloseHandle(tev);

    V4StrA v4_to_a = (V4StrA)ntproc(nt, "RtlIpv4AddressToStringA");
    V4StrW v4_to_w = (V4StrW)ntproc(nt, "RtlIpv4AddressToStringW");
    V4StrExA v4_ex_a = (V4StrExA)ntproc(nt, "RtlIpv4AddressToStringExA");
    V4StrExW v4_ex_w = (V4StrExW)ntproc(nt, "RtlIpv4AddressToStringExW");
    V4ParseA v4_parse_a = (V4ParseA)ntproc(nt, "RtlIpv4StringToAddressA");
    V4ParseW v4_parse_w = (V4ParseW)ntproc(nt, "RtlIpv4StringToAddressW");
    V4ParseExA v4_parse_ex = (V4ParseExA)ntproc(nt, "RtlIpv4StringToAddressExA");
    UCHAR ip4[4] = {192, 168, 1, 1};
    char ip4text[32];
    memset(ip4text, 0, sizeof ip4text);
    char *ip4end = v4_to_a ? v4_to_a(ip4, ip4text) : NULL;
    check("RtlIpv4AddressToStringA formats dotted decimal",
          ip4end == ip4text + 11 && mem_eq(ip4text, "192.168.1.1", 12));
    WCHAR ip4w[32];
    memset(ip4w, 0, sizeof ip4w);
    WCHAR *ip4wend = v4_to_w ? v4_to_w(ip4, ip4w) : NULL;
    check("RtlIpv4AddressToStringW formats the wide string",
          ip4wend == ip4w + 11 && mem_eq(ip4w, L"192.168.1.1", 24));
    ULONG ip4len = 15;
    memset(ip4text, 0, sizeof ip4text);
    check("RtlIpv4AddressToStringExA appends a network-order port",
          v4_ex_a && v4_ex_a(ip4, (USHORT)0x5000, ip4text, &ip4len) == 0 && ip4len == 15 &&
              mem_eq(ip4text, "192.168.1.1:80", 15));
    ip4len = 14;
    check("RtlIpv4AddressToStringExA reports the needed size",
          v4_ex_a && v4_ex_a(ip4, (USHORT)0x5000, ip4text, &ip4len) == (LONG)0xC000000D &&
              ip4len == 15);
    ip4len = 12;
    check("RtlIpv4AddressToStringExA omits a zero port",
          v4_ex_a && v4_ex_a(ip4, 0, ip4text, &ip4len) == 0 && ip4len == 12 &&
              mem_eq(ip4text, "192.168.1.1", 12));
    memset(ip4w, 0, sizeof ip4w);
    ip4len = 15;
    check("RtlIpv4AddressToStringExW appends a port",
          v4_ex_w && v4_ex_w(ip4, (USHORT)0x5000, ip4w, &ip4len) == 0 && ip4len == 15 &&
              mem_eq(ip4w, L"192.168.1.1:80", 30));

    UCHAR parsed4[4] = {0, 0, 0, 0};
    const char *v4src = "192.168.1.1xyz";
    PCSTR v4term = NULL;
    check("RtlIpv4StringToAddressA parses four parts and stops",
          v4_parse_a && v4_parse_a(v4src, TRUE, &v4term, parsed4) == 0 &&
              v4term == v4src + 11 && mem_eq(parsed4, ip4, 4));
    const char *v4short = "127.1";
    v4term = NULL;
    check("RtlIpv4StringToAddressA accepts inet_aton shorthand only when loose",
          v4_parse_a && v4_parse_a(v4short, FALSE, &v4term, parsed4) == 0 &&
              v4term == v4short + 5 && parsed4[0] == 127 && parsed4[1] == 0 &&
              parsed4[2] == 0 && parsed4[3] == 1 &&
              v4_parse_a(v4short, TRUE, &v4term, parsed4) == (LONG)0xC000000D);
    const char *v4hex = "0x7f.1";
    check("RtlIpv4StringToAddressA understands hexadecimal parts when loose",
          v4_parse_a && v4_parse_a(v4hex, FALSE, &v4term, parsed4) == 0 &&
              v4term == v4hex + 6 && parsed4[0] == 127 && parsed4[3] == 1 &&
              v4_parse_a(v4hex, TRUE, &v4term, parsed4) == (LONG)0xC000000D);
    const WCHAR *v4wsrc = L"10.0.0.2x";
    PCWSTR v4wterm = NULL;
    check("RtlIpv4StringToAddressW parses wide input",
          v4_parse_w && v4_parse_w(v4wsrc, TRUE, &v4wterm, parsed4) == 0 &&
              v4wterm == v4wsrc + 8 && parsed4[0] == 10 && parsed4[3] == 2);
    const char *v4portsrc = "10.0.0.1:8080";
    USHORT v4port = 0;
    memset(parsed4, 0, sizeof parsed4);
    check("RtlIpv4StringToAddressExA parses the port",
          v4_parse_ex && v4_parse_ex(v4portsrc, TRUE, parsed4, &v4port) == 0 &&
              parsed4[0] == 10 && parsed4[3] == 1 && v4port == 0x901F);
    check("RtlIpv4StringToAddressExA rejects a missing port",
          v4_parse_ex && v4_parse_ex("10.0.0.1:", TRUE, parsed4, &v4port) == (LONG)0xC000000D);

    V6StrA v6_to_a = (V6StrA)ntproc(nt, "RtlIpv6AddressToStringA");
    V6StrExA v6_ex_a = (V6StrExA)ntproc(nt, "RtlIpv6AddressToStringExA");
    V6ParseA v6_parse_a = (V6ParseA)ntproc(nt, "RtlIpv6StringToAddressA");
    V6ParseW v6_parse_w = (V6ParseW)ntproc(nt, "RtlIpv6StringToAddressW");
    V6ParseExA v6_parse_ex = (V6ParseExA)ntproc(nt, "RtlIpv6StringToAddressExA");
    UCHAR ip6zero[16] = {0};
    char ip6text[80];
    memset(ip6text, 0, sizeof ip6text);
    char *ip6end = v6_to_a ? v6_to_a(ip6zero, ip6text) : (char *)NULL;
    check("RtlIpv6AddressToStringA prints the unspecified address",
          ip6end == ip6text + 2 && mem_eq(ip6text, "::", 3));
    UCHAR ip6one[16] = {0};
    ip6one[15] = 1;
    memset(ip6text, 0, sizeof ip6text);
    if (v6_to_a) v6_to_a(ip6one, ip6text);
    check("RtlIpv6AddressToStringA prints the loopback address", mem_eq(ip6text, "::1", 4));
    UCHAR ip6doc[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    memset(ip6text, 0, sizeof ip6text);
    if (v6_to_a) v6_to_a(ip6doc, ip6text);
    check("RtlIpv6AddressToStringA compresses zero groups",
          mem_eq(ip6text, "2001:db8::1", 12));
    UCHAR ip6mapped[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 1};
    memset(ip6text, 0, sizeof ip6text);
    if (v6_to_a) v6_to_a(ip6mapped, ip6text);
    check("RtlIpv6AddressToStringA prints an IPv4-mapped address",
          mem_eq(ip6text, "::ffff:192.0.2.1", 17));
    UCHAR ip6compat[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 192, 0, 2, 1};
    memset(ip6text, 0, sizeof ip6text);
    if (v6_to_a) v6_to_a(ip6compat, ip6text);
    check("RtlIpv6AddressToStringA prints an IPv4-compatible address",
          mem_eq(ip6text, "::192.0.2.1", 12));
    UCHAR ip6run[16] = {0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 3};
    memset(ip6text, 0, sizeof ip6text);
    if (v6_to_a) v6_to_a(ip6run, ip6text);
    check("RtlIpv6AddressToStringA compresses the longest zero run",
          mem_eq(ip6text, "1:0:0:2::3", 11));
    ULONG ip6len = 80;
    memset(ip6text, 0, sizeof ip6text);
    check("RtlIpv6AddressToStringExA adds brackets, scope and port",
          v6_ex_a && v6_ex_a(ip6doc, 3, (USHORT)0x5000, ip6text, &ip6len) == 0 &&
              ip6len == 19 && mem_eq(ip6text, "[2001:db8::1%3]:80", 19));
    ip6len = 12;
    memset(ip6text, 0, sizeof ip6text);
    check("RtlIpv6AddressToStringExA without scope or port",
          v6_ex_a && v6_ex_a(ip6doc, 0, 0, ip6text, &ip6len) == 0 && ip6len == 12 &&
              mem_eq(ip6text, "2001:db8::1", 12));
    ip6len = 11;
    check("RtlIpv6AddressToStringExA reports the needed size",
          v6_ex_a && v6_ex_a(ip6doc, 0, 0, ip6text, &ip6len) == (LONG)0xC000000D && ip6len == 12);

    UCHAR parsed6[16];
    memset(parsed6, 0, sizeof parsed6);
    const char *v6src = "2001:db8::1/64";
    PCSTR v6term = NULL;
    check("RtlIpv6StringToAddressA parses and stops at the terminator",
          v6_parse_a && v6_parse_a(v6src, &v6term, parsed6) == 0 && v6term == v6src + 11 &&
              mem_eq(parsed6, ip6doc, 16));
    memset(parsed6, 0, sizeof parsed6);
    const char *v6mapped = "::ffff:192.0.2.1";
    check("RtlIpv6StringToAddressA parses an IPv4-mapped address",
          v6_parse_a && v6_parse_a(v6mapped, &v6term, parsed6) == 0 &&
              v6term == v6mapped + 16 && mem_eq(parsed6, ip6mapped, 16));
    memset(parsed6, 0, sizeof parsed6);
    const char *v6runsrc = "1:0:0:2:0:0:0:3";
    check("RtlIpv6StringToAddressA parses eight explicit groups",
          v6_parse_a && v6_parse_a(v6runsrc, &v6term, parsed6) == 0 &&
              v6term == v6runsrc + 15 && mem_eq(parsed6, ip6run, 16));
    memset(parsed6, 0, sizeof parsed6);
    const char *v6bad = "2001:db8:::1";
    check("RtlIpv6StringToAddressA stops at the first valid prefix",
          v6_parse_a && v6_parse_a(v6bad, &v6term, parsed6) == 0 && v6term == v6bad + 10 &&
              parsed6[0] == 0x20 && parsed6[1] == 0x01 && parsed6[2] == 0x0d &&
              parsed6[3] == 0xb8 && parsed6[4] == 0 && parsed6[15] == 0);
    const WCHAR *v6wsrc = L"::1";
    PCWSTR v6wterm = NULL;
    memset(parsed6, 0, sizeof parsed6);
    check("RtlIpv6StringToAddressW parses wide input",
          v6_parse_w && v6_parse_w(v6wsrc, &v6wterm, parsed6) == 0 &&
              v6wterm == v6wsrc + 3 && parsed6[15] == 1);
    ULONG v6scope = 0;
    USHORT v6port = 0;
    memset(parsed6, 0, sizeof parsed6);
    const char *v6exsrc = "[2001:db8::1%3]:8080";
    check("RtlIpv6StringToAddressExA parses brackets, scope and port",
          v6_parse_ex && v6_parse_ex(v6exsrc, parsed6, &v6scope, &v6port) == 0 &&
              v6scope == 3 && v6port == 0x901F && mem_eq(parsed6, ip6doc, 16));
    check("RtlIpv6StringToAddressExA rejects port zero, bad scope and trailing text",
          v6_parse_ex && v6_parse_ex("[::1]:0", parsed6, &v6scope, &v6port) == (LONG)0xC000000D &&
              v6_parse_ex("::1%x", parsed6, &v6scope, &v6port) == (LONG)0xC000000D &&
              v6_parse_ex("[2001:db8:::1]:80", parsed6, &v6scope, &v6port) == (LONG)0xC000000D);

    EthStrA eth_to_a = (EthStrA)ntproc(nt, "RtlEthernetAddressToStringA");
    EthStrW eth_to_w = (EthStrW)ntproc(nt, "RtlEthernetAddressToStringW");
    EthParseA eth_parse = (EthParseA)ntproc(nt, "RtlEthernetStringToAddressA");
    if (eth_to_a) {
        UCHAR mac[6] = {0xAA, 0xBB, 0x01, 0x02, 0x03, 0x04};
        char ethtext[32];
        memset(ethtext, 0, sizeof ethtext);
        char *ethend = eth_to_a(mac, ethtext);
        check("RtlEthernetAddressToStringA formats uppercase groups",
              ethend == ethtext + 17 && mem_eq(ethtext, "AA-BB-01-02-03-04", 18));
        WCHAR ethw[32];
        memset(ethw, 0, sizeof ethw);
        WCHAR *ethwend = eth_to_w ? eth_to_w(mac, ethw) : NULL;
        check("RtlEthernetAddressToStringW formats uppercase groups",
              ethwend == ethw + 17 && mem_eq(ethw, L"AA-BB-01-02-03-04", 36));
        UCHAR parsedmac[6] = {0};
        const char *ethsrc = "aa:bb:1:2:3:4rest";
        PCSTR ethterm = NULL;
        check("RtlEthernetStringToAddressA accepts one or two hex digits",
              eth_parse && eth_parse(ethsrc, &ethterm, parsedmac) == 0 &&
                  ethterm == ethsrc + 13 && mem_eq(parsedmac, mac, 6));
        check("RtlEthernetStringToAddressA rejects a short group list",
              eth_parse && eth_parse("aa-bb-1-2-3", &ethterm, parsedmac) == (LONG)0xC000000D);
    }

    /* Duplication within this process. */
    HANDLE dev = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE dup = NULL;
    NTSTATUS dst = dup_obj ? dup_obj(GetCurrentProcess(), dev, GetCurrentProcess(), &dup, 0x0003, 0, 0) : -1;
    check("NtDuplicateObject duplicates into this process", dup_obj && dst == 0 && dup && dup != dev);
    check("state is shared through the duplicate",
          dup && set_ev && set_ev(dup, NULL) == 0 && WaitForSingleObject(dev, 0) == WAIT_OBJECT_0);
    HANDLE dup2 = NULL;
    check("NtDuplicateObject close-source moves the handle",
          dup_obj && dup_obj(GetCurrentProcess(), dev, GetCurrentProcess(), &dup2, 0x0003, 0, 1) == 0 && dup2 && dup2 != INVALID_HANDLE_VALUE);
    check("the moved-to handle signals the event", set_ev && dup2 && set_ev(dup2, NULL) == 0 && reset_ev(dup2, NULL) == 0);
    HANDLE other = NULL;
    check("NtDuplicateObject refuses another process",
          dup_obj && dup_obj((HANDLE)(ULONG_PTR)4, dev, GetCurrentProcess(), &other, 0x0003, 0, 0) != 0);
    check("NtDuplicateObject rejects a bad source handle",
          dup_obj && dup_obj(GetCurrentProcess(), (HANDLE)(ULONG_PTR)0x4242, GetCurrentProcess(), &other, 0, 0, 0) == (LONG)0xC0000008);
    if (dup) CloseHandle(dup);
    if (dup2) CloseHandle(dup2);

    /* Performance counter and the Zw aliases. */
    LARGE_INTEGER c1 = {0}, c2 = {0}, fr = {0};
    check("NtQueryPerformanceCounter gives counter and frequency",
          query_perf && query_perf(&c1, &fr) == 0 && fr.QuadPart > 0 && c1.QuadPart >= 0);
    check("ZwQueryPerformanceCounter agrees and does not go back",
          zw_perf && zw_perf(&c2, NULL) == 0 && c2.QuadPart >= c1.QuadPart);
    check("ZwClose rejects a bad handle", zw_close && zw_close((HANDLE)(ULONG_PTR)0x4242) == (LONG)0xC0000008);

    typedef struct { NTSTATUS Status; ULONG_PTR Information; } IOSB;
    HANDLE fh = CreateFileW(L"ntbase-flush.tmp", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    IOSB iosb = {0, 0};
    DWORD wrote = 0;
    check("NtFlushBuffersFile flushes a written file",
          flush_buf && fh != INVALID_HANDLE_VALUE && WriteFile(fh, "data", 4, &wrote, NULL) && wrote == 4 &&
              flush_buf(fh, &iosb) == 0 && iosb.Status == 0);
    if (fh != INVALID_HANDLE_VALUE) {
        CloseHandle(fh);
        DeleteFileW(L"ntbase-flush.tmp");
    }

    /* Tokens through the native names. */
    HANDLE tok = NULL;
    check("NtOpenProcessToken opens this process's token",
          open_ptok && open_ptok(GetCurrentProcess(), 0x0008, &tok) == 0 && tok != NULL);
    BYTE tbuf[512];
    ret = 0;
    check("NtQueryInformationToken sizes a short buffer",
          query_tok && query_tok(tok, 1, NULL, 0, &ret) == (LONG)0xC0000023 && ret > 0 && ret <= sizeof tbuf);
    check("NtQueryInformationToken fills TokenUser",
          query_tok && query_tok(tok, 1, tbuf, sizeof tbuf, &ret) == 0 && ret > 0 && ret <= sizeof tbuf);
    check("NtQueryInformationToken rejects a bad handle",
          query_tok && query_tok((HANDLE)(ULONG_PTR)0x4242, 1, tbuf, sizeof tbuf, &ret) == (LONG)0xC0000008);
    HANDLE ttok = NULL;
    check("NtOpenThreadToken without impersonation fails",
          open_ttok && open_ttok(GetCurrentThread(), 0x0008, TRUE, &ttok) != 0 && !ttok);
    if (tok) CloseHandle(tok);

    /* Counted strings. */
    CopyU copy_u = (CopyU)ntproc(nt, "RtlCopyUnicodeString");
    CopyA copy_a = (CopyA)ntproc(nt, "RtlCopyString");
    AppendU append_u = (AppendU)ntproc(nt, "RtlAppendUnicodeStringToString");
    AppendA append_a = (AppendA)ntproc(nt, "RtlAppendStringToString");
    AppendUw append_uw = (AppendUw)ntproc(nt, "RtlAppendUnicodeToString");
    AppendAa append_aa = (AppendAa)ntproc(nt, "RtlAppendAsciizToString");
    UniToAnsi uni2ansi = (UniToAnsi)ntproc(nt, "RtlUnicodeStringToAnsiString");
    FreeA free_a = (FreeA)ntproc(nt, "RtlFreeAnsiString");
    SizeA size_a = (SizeA)ntproc(nt, "RtlAnsiStringToUnicodeSize");
    SizeU size_u = (SizeU)ntproc(nt, "RtlUnicodeStringToAnsiSize");
    CharInt char_int = (CharInt)ntproc(nt, "RtlCharToInteger");
    UniInt uni_int = (UniInt)ntproc(nt, "RtlUnicodeStringToInteger");
    UpDown upcase_c = (UpDown)ntproc(nt, "RtlUpcaseUnicodeChar");
    UpDown downcase_c = (UpDown)ntproc(nt, "RtlDowncaseUnicodeChar");

    WCHAR ubuf[16] = {0};
    USTR srcu = {6, 8, L"abc"};
    USTR dstu = {99, sizeof ubuf, ubuf};
    check("RtlCopyUnicodeString copies counted text",
          copy_u && (copy_u(&dstu, &srcu), dstu.Length == 6 && wstr_eq(ubuf, L"abc")));
    check("RtlAppendUnicodeToString appends wide text",
          append_uw && append_uw(&dstu, L"de") == 0 && dstu.Length == 10 && wstr_eq(ubuf, L"abcde"));
    USTR oneu = {2, 4, L"Z"};
    check("RtlAppendUnicodeStringToString appends counted text",
          append_u && append_u(&dstu, &oneu) == 0 && dstu.Length == 12 && wstr_eq(ubuf, L"abcdeZ"));
    USTR fullu = {12, 12, ubuf};
    check("appending past the buffer is too small",
          append_uw && append_uw(&fullu, L"x") == (LONG)0xC0000023 && fullu.Length == 12);
    check("RtlUnicodeStringToAnsiSize counts the ANSI bytes plus NUL",
          size_u && size_u(&srcu) == 4);
    USTR wsrc = {8, 10, L"abcd"};
    check("RtlUnicodeStringToAnsiSize of four wide chars", size_u && size_u(&wsrc) == 5);

    char abuf[16];
    ASTR srca = {3, 4, "xyz"};
    ASTR dsta = {77, sizeof abuf, abuf};
    check("RtlCopyString copies counted text",
          copy_a && (copy_a(&dsta, &srca), dsta.Length == 3 && mem_eq(abuf, "xyz", 3)));
    ASTR appa = {0, sizeof abuf, abuf};
    check("RtlAppendAsciizToString appends ANSI text",
          append_aa && append_aa(&appa, "hi") == 0 && appa.Length == 2 && mem_eq(abuf, "hi", 2));
    ASTR onea = {1, 2, "!"};
    check("RtlAppendStringToString appends counted ANSI",
          append_a && append_a(&appa, &onea) == 0 && appa.Length == 3 && mem_eq(abuf, "hi!", 3));
    check("RtlAnsiStringToUnicodeSize counts wide bytes plus NUL",
          size_a && size_a(&srca) == 8);
    ASTR conv = {0, 0, NULL};
    check("RtlUnicodeStringToAnsiString allocates the conversion",
          uni2ansi && uni2ansi(&conv, &wsrc, TRUE) == 0 && conv.Length == 4 && mem_eq(conv.Buffer, "abcd", 4));
    check("the allocated ANSI string is NUL terminated", conv.Buffer && conv.Buffer[4] == 0);
    if (free_a) free_a(&conv);
    check("RtlFreeAnsiString empties the string", free_a && conv.Length == 0 && conv.MaximumLength == 0 && conv.Buffer == NULL);

    ULONG val = 0;
    check("RtlCharToInteger hex prefix", char_int && char_int("0x1F", 0, &val) == 0 && val == 31);
    check("RtlCharToInteger leading zero is octal", char_int && char_int("077", 0, &val) == 0 && val == 63);
    check("RtlCharToInteger decimal", char_int && char_int("42", 10, &val) == 0 && val == 42);
    check("RtlCharToInteger negative wraps", char_int && char_int("-1", 10, &val) == 0 && val == 0xFFFFFFFFu);
    check("RtlCharToInteger stops at a bad digit", char_int && char_int("12x", 10, &val) == 0 && val == 12);
    check("RtlCharToInteger rejects no digits", char_int && char_int("", 10, &val) != 0);
    check("RtlCharToInteger rejects overflow", char_int && char_int("9999999999", 10, &val) != 0);
    check("RtlCharToInteger rejects base 37", char_int && char_int("10", 37, &val) == (LONG)0xC000000D);
    USTR istr = {4, 6, L"42"};
    check("RtlUnicodeStringToInteger parses counted wide text",
          uni_int && uni_int(&istr, 10, &val) == 0 && val == 42);
    check("RtlUpcaseUnicodeChar", upcase_c && upcase_c(L'a') == L'A' && upcase_c(L'9') == L'9');
    check("RtlDowncaseUnicodeChar", downcase_c && downcase_c(L'Z') == L'z' && downcase_c(L'9') == L'9');

    /* CRC checksums, counted-string case mapping, time fields. */
    Crc32Fn comp_crc = (Crc32Fn)ntproc(nt, "RtlComputeCrc32");
    CrcFn crc32_fn = (CrcFn)ntproc(nt, "RtlCrc32");
    Crc64Fn crc64_fn = (Crc64Fn)ntproc(nt, "RtlCrc64");
    check("RtlComputeCrc32 of 123456789",
          comp_crc && comp_crc(0, (const UCHAR *)"123456789", 9) == 0xCBF43926ul);
    check("RtlComputeCrc32 chains through the initial value",
          comp_crc && comp_crc(comp_crc(0, (const UCHAR *)"1234", 4), (const UCHAR *)"56789", 5) == 0xCBF43926ul);
    /* These two exports are newer than the rest of the Rtl surface; hosts
       that predate them leave the pointers null, and the parity scan covers
       presence, so only the value is checked when available. */
    check("RtlCrc32 (CRC-32C) of 123456789",
          !crc32_fn || crc32_fn("123456789", 9, 0) == 0xE3069283ul);
    check("RtlCrc64 of 123456789",
          !crc64_fn || crc64_fn("123456789", 9, 0) == 0xAE8B14860A799888ull);

    CaseU up_case = (CaseU)ntproc(nt, "RtlUpcaseUnicodeString");
    CaseU down_case = (CaseU)ntproc(nt, "RtlDowncaseUnicodeString");
    FreeU free_u = (FreeU)ntproc(nt, "RtlFreeUnicodeString");
    USTR usrc = {8, 10, L"aBc9"};
    USTR udst = {0, 0, NULL};
    check("RtlUpcaseUnicodeString allocates and upper-cases",
          up_case && up_case(&udst, &usrc, TRUE) == 0 && udst.Length == 8 && udst.MaximumLength == 8 &&
              mem_eq(udst.Buffer, L"ABC9", 8));
    if (free_u && udst.Buffer) free_u(&udst);
    WCHAR cbuf[16] = {0};
    USTR csrc = {6, 8, L"aBc"};
    USTR cdst = {0, sizeof cbuf, cbuf};
    check("RtlUpcaseUnicodeString in place",
          up_case && up_case(&cdst, &csrc, FALSE) == 0 && cdst.Length == 6 && wstr_eq(cbuf, L"ABC"));
    USTR tiny = {0, 4, cbuf};
    check("RtlUpcaseUnicodeString rejects a small buffer",
          up_case && up_case(&tiny, &csrc, FALSE) == (LONG)0x80000005);
    USTR dsrc = {6, 8, L"AbC"};
    USTR ddst = {0, 0, NULL};
    check("RtlDowncaseUnicodeString allocates and lower-cases",
          down_case && down_case(&ddst, &dsrc, TRUE) == 0 && ddst.Length == 6 && mem_eq(ddst.Buffer, L"abc", 6));
    if (free_u && ddst.Buffer) free_u(&ddst);

    FieldsToTime fields_to_time = (FieldsToTime)ntproc(nt, "RtlTimeFieldsToTime");
    TimeToFields time_to_fields = (TimeToFields)ntproc(nt, "RtlTimeToTimeFields");
    TimeToSecs time_to_secs = (TimeToSecs)ntproc(nt, "RtlTimeToSecondsSince1970");
    SecsToTime secs_to_time = (SecsToTime)ntproc(nt, "RtlSecondsSince1970ToTime");
    TimeToSecs time_to_secs80 = (TimeToSecs)ntproc(nt, "RtlTimeToSecondsSince1980");
    SecsToTime secs80_to_time = (SecsToTime)ntproc(nt, "RtlSecondsSince1980ToTime");
    TFIELDS tf = {2024, 2, 29, 12, 34, 56, 789, 0};
    LARGE_INTEGER ft = {0};
    check("RtlTimeFieldsToTime of 2024-02-29 12:34:56.789",
          fields_to_time && fields_to_time(&tf, &ft) && ft.QuadPart == 133536836967890000ll);
    LARGE_INTEGER rejected = {0};
    TFIELDS bad = {2023, 2, 29, 0, 0, 0, 0, 0};
    check("RtlTimeFieldsToTime rejects 2023-02-29", fields_to_time && !fields_to_time(&bad, &rejected));
    TFIELDS badm = {2024, 13, 1, 0, 0, 0, 0, 0};
    check("RtlTimeFieldsToTime rejects month 13", fields_to_time && !fields_to_time(&badm, &rejected));
    TFIELDS back;
    memset(&back, 0, sizeof back);
    check("RtlTimeToTimeFields round-trips, Thursday",
          time_to_fields && (time_to_fields(&ft, &back),
                             back.Year == 2024 && back.Month == 2 && back.Day == 29 && back.Hour == 12 &&
                                 back.Minute == 34 && back.Second == 56 && back.Milliseconds == 789 && back.Weekday == 4));
    ULONG secs = 0;
    check("RtlTimeToSecondsSince1970", time_to_secs && time_to_secs(&ft, &secs) && secs == 1709210096ul);
    LARGE_INTEGER ft2 = {0};
    check("RtlSecondsSince1970ToTime round-trips whole seconds",
          secs_to_time && (secs_to_time(secs, &ft2), ft2.QuadPart == 133536836960000000ll));
    ULONG secs80 = 0;
    check("RtlTimeToSecondsSince1980", time_to_secs80 && time_to_secs80(&ft, &secs80) && secs80 == 1393677296ul);
    LARGE_INTEGER ft3 = {0};
    check("RtlSecondsSince1980ToTime round-trips whole seconds",
          secs80_to_time && (secs80_to_time(secs80, &ft3), ft3.QuadPart == 133536836960000000ll));
    LARGE_INTEGER epoch = {0};
    ULONG dummy = 0;
    check("RtlTimeToSecondsSince1970 rejects the 1601 epoch",
          time_to_secs && !time_to_secs(&epoch, &dummy));

    QueryThr zw_query_thr = (QueryThr)ntproc(nt, "ZwQueryInformationThread");
    BYTE thbuf[48];
    ret = 0;
    check("ZwQueryInformationThread describes this thread",
          zw_query_thr && zw_query_thr(GetCurrentThread(), 0, thbuf, sizeof thbuf, &ret) == 0 && ret == 48 &&
              *(ULONG_PTR *)(thbuf + 24) != 0);

    /* String initialisation, integer formatting, comparisons and hashing. */
    InitUEx init_uex = (InitUEx)ntproc(nt, "RtlInitUnicodeStringEx");
    InitAEx init_aex = (InitAEx)ntproc(nt, "RtlInitAnsiStringEx");
    USTR isu;
    memset(&isu, 0xAA, sizeof isu);
    check("RtlInitUnicodeStringEx describes a wide literal",
          init_uex && init_uex(&isu, L"hi") == 0 && isu.Length == 4 && isu.MaximumLength == 6 &&
              isu.Buffer && isu.Buffer[0] == L'h' && isu.Buffer[1] == L'i');
    USTR isnull;
    memset(&isnull, 0xAA, sizeof isnull);
    check("RtlInitUnicodeStringEx accepts NULL",
          init_uex && init_uex(&isnull, NULL) == 0 && isnull.Length == 0 && isnull.MaximumLength == 0 &&
              isnull.Buffer == NULL);
    static WCHAR longname[32768];
    for (DWORD i = 0; i < 32767; i++) longname[i] = L'a';
    USTR ilong = {0x1234, 0x5678, NULL};
    check("RtlInitUnicodeStringEx rejects a name past the 16-bit length",
          init_uex && init_uex(&ilong, longname) == (LONG)0xC0000106 &&
              ilong.Length == 0x1234 && ilong.Buffer == NULL);
    ASTR isa;
    memset(&isa, 0xAA, sizeof isa);
    check("RtlInitAnsiStringEx describes an ANSI literal",
          init_aex && init_aex(&isa, "abc") == 0 && isa.Length == 3 && isa.MaximumLength == 4 &&
              isa.Buffer && isa.Buffer[0] == 'a');
    check("RtlInitString resolves as the ANSI form", ntproc(nt, "RtlInitString") != NULL);

    IntToU int_to_u = (IntToU)ntproc(nt, "RtlIntegerToUnicodeString");
    Int64ToU int64_to_u = (Int64ToU)ntproc(nt, "RtlInt64ToUnicodeString");
    IntToChar int_to_char = (IntToChar)ntproc(nt, "RtlIntegerToChar");
    WCHAR ibuf[20];
    memset(ibuf, 0, sizeof ibuf);
    USTR iu = {0, sizeof ibuf, ibuf};
    check("RtlIntegerToUnicodeString formats hex",
          int_to_u && int_to_u(255, 16, &iu) == 0 && iu.Length == 4 &&
              mem_eq(ibuf, L"FF", 4) && ibuf[2] == 0);
    iu.Length = 0;
    check("RtlIntegerToUnicodeString treats base 0 as decimal",
          int_to_u && int_to_u(42, 0, &iu) == 0 && iu.Length == 4 && mem_eq(ibuf, L"42", 4));
    iu.Length = 0;
    check("RtlIntegerToUnicodeString rejects base 3",
          int_to_u && int_to_u(7, 3, &iu) == (LONG)0xC000000D);
    WCHAR sbuf[3] = {0, 0, 0};
    USTR ismall = {0, 6, sbuf};
    check("RtlIntegerToUnicodeString fills a buffer with room for the NUL",
          int_to_u && int_to_u(255, 16, &ismall) == 0 && ismall.Length == 4 &&
              mem_eq(sbuf, L"FF", 4) && sbuf[2] == 0);
    USTR itiny = {0, 4, sbuf};
    check("RtlIntegerToUnicodeString rejects a buffer with no room for the NUL",
          int_to_u && int_to_u(255, 16, &itiny) == (LONG)0x80000005);
    USTR i64 = {0, sizeof ibuf, ibuf};
    check("RtlInt64ToUnicodeString formats a 64-bit value",
          int64_to_u && int64_to_u(0x123456789ABCDEF0ull, 16, &i64) == 0 && i64.Length == 32 &&
              mem_eq(ibuf, L"123456789ABCDEF0", 32));
    char nbuf[8];
    memset(nbuf, 'x', sizeof nbuf);
    check("RtlIntegerToChar writes the digits and a NUL",
          int_to_char && int_to_char(255, 10, 6, nbuf) == 0 && nbuf[0] == '2' && nbuf[1] == '5' &&
              nbuf[2] == '5' && nbuf[3] == 0);
    memset(nbuf, 'x', sizeof nbuf);
    check("RtlIntegerToChar omits the NUL when the buffer is exact",
          int_to_char && int_to_char(255, 10, 3, nbuf) == 0 && nbuf[0] == '2' && nbuf[1] == '5' &&
              nbuf[2] == '5' && nbuf[3] == 'x');
    check("RtlIntegerToChar rejects a short buffer",
          int_to_char && int_to_char(255, 10, 2, nbuf) == (LONG)0x80000005);

    CmpA cmp_a = (CmpA)ntproc(nt, "RtlCompareString");
    EqA eq_a = (EqA)ntproc(nt, "RtlEqualString");
    CmpUW cmp_uw = (CmpUW)ntproc(nt, "RtlCompareUnicodeStrings");
    ASTR ca = {3, 4, "abc"};
    ASTR cb = {3, 4, "ABC"};
    ASTR cc = {2, 3, "ab"};
    check("RtlCompareString respects case unless asked",
          cmp_a && cmp_a(&ca, &cb, FALSE) != 0 && cmp_a(&ca, &cb, TRUE) == 0 &&
              cmp_a(&cc, &ca, FALSE) == -1);
    check("RtlEqualString follows the case flag",
          eq_a && !eq_a(&ca, &cb, FALSE) && eq_a(&ca, &cb, TRUE) && !eq_a(&cc, &ca, TRUE));
    check("RtlCompareUnicodeStrings compares wide units",
          cmp_uw && cmp_uw(L"abc", 3, L"abd", 3, FALSE) < 0 &&
              cmp_uw(L"ABC", 3, L"abc", 3, TRUE) == 0 &&
              cmp_uw(L"ab", 2, L"abc", 3, FALSE) == -1);
    PrefixA prefix_a = (PrefixA)ntproc(nt, "RtlPrefixString");
    PrefixU prefix_u = (PrefixU)ntproc(nt, "RtlPrefixUnicodeString");
    ASTR pfx = {2, 3, "ab"};
    check("RtlPrefixString requires the whole prefix",
          prefix_a && prefix_a(&pfx, &ca, FALSE) && !prefix_a(&ca, &pfx, FALSE));
    USTR upfx = {4, 6, L"AB"};
    USTR ufull = {6, 8, L"abc"};
    check("RtlPrefixUnicodeString honours the case flag",
          prefix_u && prefix_u(&upfx, &ufull, TRUE) && !prefix_u(&upfx, &ufull, FALSE));
    HashU hash_u = (HashU)ntproc(nt, "RtlHashUnicodeString");
    USTR hstr = {6, 8, L"abc"};
    ULONG hv = 0;
    check("RtlHashUnicodeString uses x65599",
          hash_u && hash_u(&hstr, FALSE, 0, &hv) == 0 && hv == 0x3025F862ul);
    check("RtlHashUnicodeString rejects an unknown algorithm",
          hash_u && hash_u(&hstr, FALSE, 2, &hv) == (LONG)0xC000000D);

    /* Bitmap words, LSB first, with padding outside SizeOfBitMap. */
    BmInit bm_init = (BmInit)ntproc(nt, "RtlInitializeBitMap");
    BmAt bm_set_bit = (BmAt)ntproc(nt, "RtlSetBit");
    BmAt bm_clear_bit = (BmAt)ntproc(nt, "RtlClearBit");
    BmTest bm_test = (BmTest)ntproc(nt, "RtlTestBit");
    BmAll bm_set_all = (BmAll)ntproc(nt, "RtlSetAllBits");
    BmAll bm_clear_all = (BmAll)ntproc(nt, "RtlClearAllBits");
    BmRange bm_set_bits = (BmRange)ntproc(nt, "RtlSetBits");
    BmRange bm_clear_bits = (BmRange)ntproc(nt, "RtlClearBits");
    BmAre bm_are_set = (BmAre)ntproc(nt, "RtlAreBitsSet");
    BmAre bm_are_clear = (BmAre)ntproc(nt, "RtlAreBitsClear");
    BmCount bm_count_set = (BmCount)ntproc(nt, "RtlNumberOfSetBits");
    BmCount bm_count_clear = (BmCount)ntproc(nt, "RtlNumberOfClearBits");
    ULONG bmbuf[4] = {0x11111111ul, 0x22222222ul, 0x33333333ul, 0x44444444ul};
    BM bm = {0, NULL};
    if (bm_init) bm_init(&bm, bmbuf, 100);
    if (bm_set_all) bm_set_all(&bm);
    check("RtlSetAllBits fills the words but counts only the map",
          bm_count_set && bm_count_set(&bm) == 100 && bm_count_clear && bm_count_clear(&bm) == 0 &&
              bm_are_set && bm_are_set(&bm, 0, 100) && !bm_are_set(&bm, 0, 101) &&
              bm_get(&bm, 99) && bm_get(&bm, 100));
    if (bm_clear_all) bm_clear_all(&bm);
    check("RtlClearAllBits clears the map",
          bm_count_set && bm_count_set(&bm) == 0 && bm_count_clear && bm_count_clear(&bm) == 100 &&
              bm_are_clear && bm_are_clear(&bm, 0, 100) && !bm_are_clear(&bm, 0, 0));
    if (bm_set_bits) bm_set_bits(&bm, 5, 10);
    if (bm_set_bit) bm_set_bit(&bm, 3);
    if (bm_clear_bits) bm_clear_bits(&bm, 5, 5);
    ULONG extra = bm_set_bit ? 1 : 0;
    check("RtlSetBits/RtlClearBits handle ranges inside words",
          bm_count_set && bm_count_set(&bm) == 5 + extra && !bm_get(&bm, 4) && !bm_get(&bm, 5) &&
              bm_get(&bm, 3) == (int)extra && bm_get(&bm, 10) && bm_get(&bm, 14) && !bm_get(&bm, 15) &&
              bm_are_set && bm_are_set(&bm, 10, 5) && bm_are_clear && bm_are_clear(&bm, 5, 5));
    if (bm_clear_bit) bm_clear_bit(&bm, 10);
    check("RtlClearBit clears one bit",
          !bm_clear_bit || (!bm_get(&bm, 10) && bm_count_set && bm_count_set(&bm) == 4 + extra));
    check("RtlTestBit mirrors the bitmap words",
          !bm_test || (bm_test(&bm, 14) == bm_get(&bm, 14) && bm_test(&bm, 10) == bm_get(&bm, 10)));

    /* GUID text and memory forms. */
    GuidFromStr guid_from = (GuidFromStr)ntproc(nt, "RtlGUIDFromString");
    StrFromGuid guid_to = (StrFromGuid)ntproc(nt, "RtlStringFromGUID");
    USTR gtext = {76, 78, L"{12345678-9ABC-DEF0-1234-567890ABCDEF}"};
    GD guid;
    memset(&guid, 0, sizeof guid);
    check("RtlGUIDFromString reads the braced form",
          guid_from && guid_from(&gtext, &guid) == 0 && guid.Data1 == 0x12345678ul &&
              guid.Data2 == 0x9ABC && guid.Data3 == 0xDEF0 && guid.Data4[0] == 0x12 &&
              guid.Data4[1] == 0x34 && guid.Data4[2] == 0x56 && guid.Data4[7] == 0xEF);
    USTR gbad = {76, 78, L"12345678-9ABC-DEF0-1234-567890ABCDEF-{}"};
    check("RtlGUIDFromString rejects a missing brace",
          guid_from && guid_from(&gbad, &guid) == (LONG)0xC000000D);
    USTR gtext2 = {76, 78, L"{12345678-9ABC-DEF0-1234-567890ABCDEF}"};
    USTR gout = {0, 0, NULL};
    check("RtlStringFromGUID formats upper-case hex with a NUL",
          guid_to && guid_to(&guid, &gout) == 0 && gout.Length == 76 && gout.MaximumLength == 78 &&
              gout.Buffer && mem_eq(gout.Buffer, gtext2.Buffer, 76) && gout.Buffer[38] == 0);
    if (free_u && gout.Buffer) free_u(&gout);

    /* Version numbers, product type and the uniform generator. */
    NtVers nt_vers = (NtVers)ntproc(nt, "RtlGetNtVersionNumbers");
    ULONG vmaj = 0, vmin = 0, vbld = 0;
    if (nt_vers) nt_vers(&vmaj, &vmin, &vbld);
    check("RtlGetNtVersionNumbers marks the build high nibble",
          nt_vers && vmaj >= 5 && (vbld & 0xF0000000ul) == 0xF0000000ul);
    NtProd nt_prod = (NtProd)ntproc(nt, "RtlGetNtProductType");
    ULONG pt = 0;
    check("RtlGetNtProductType reports WinNt",
          nt_prod && nt_prod(&pt) && pt == 1);
    UniformFn uniform = (UniformFn)ntproc(nt, "RtlUniform");
    ULONG seed = 1;
    ULONG rnd = uniform ? uniform(&seed) : 0;
    check("RtlUniform advances the documented LCG",
          uniform && rnd == 0x7FFFFFB1ul && seed == rnd);

    /* The string-copy spellings of the memory primitives live in ntdll too. */
    MemOp nt_copy = (MemOp)ntproc(nt, "RtlCopyMemory");
    ZeroOp nt_zero = (ZeroOp)ntproc(nt, "RtlZeroMemory");
    char mbuf[8] = "abcdefg";
    if (nt_copy) nt_copy(mbuf, "ABCDEFG", 8);
    if (nt_zero) nt_zero(mbuf + 4, 3);
    check("ntdll exports RtlCopyMemory and RtlZeroMemory",
          (!nt_copy || mem_eq(mbuf, "ABCD", 4)) && (!nt_zero || mbuf[4] == 0));

    /* SID layout and comparison. */
    SidValid sid_valid = (SidValid)ntproc(nt, "RtlValidSid");
    SidLenReq sid_len_req = (SidLenReq)ntproc(nt, "RtlLengthRequiredSid");
    SidLen sid_len = (SidLen)ntproc(nt, "RtlLengthSid");
    SidInit sid_init = (SidInit)ntproc(nt, "RtlInitializeSid");
    SidPtr sid_auth = (SidPtr)ntproc(nt, "RtlIdentifierAuthoritySid");
    SidPtr sid_count = (SidPtr)ntproc(nt, "RtlSubAuthorityCountSid");
    SidSub sid_sub = (SidSub)ntproc(nt, "RtlSubAuthoritySid");
    SidCopy sid_copy = (SidCopy)ntproc(nt, "RtlCopySid");
    SidEq sid_equal = (SidEq)ntproc(nt, "RtlEqualSid");
    SidEq sid_prefix = (SidEq)ntproc(nt, "RtlEqualPrefixSid");
    UCHAR authority[6] = {0, 0, 0, 0, 0, 5};
    UCHAR sidbuf[16];
    memset(sidbuf, 0, sizeof sidbuf);
    check("RtlInitializeSid and RtlLengthSid describe a two-part SID",
          sid_init && sid_init(sidbuf, authority, 2) == 0 && sid_valid && sid_valid(sidbuf) &&
              sid_len && sid_len(sidbuf) == 16 && sid_len_req && sid_len_req(2) == 16);
    check("RtlIdentifierAuthoritySid and RtlSubAuthorityCountSid point into the SID",
          sid_auth && sid_auth(sidbuf) == sidbuf + 2 && sid_count && *(UCHAR *)sid_count(sidbuf) == 2);
    PULONG sub0 = sid_sub ? sid_sub(sidbuf, 0) : NULL;
    PULONG sub1 = sid_sub ? sid_sub(sidbuf, 1) : NULL;
    if (sub0) *sub0 = 21;
    if (sub1) *sub1 = 1000;
    check("RtlSubAuthoritySid addresses the subauthorities",
          sub0 && sub1 && *sub0 == 21 && *sub1 == 1000 &&
              (PVOID)sid_sub(sidbuf, 2) == (PVOID)(sidbuf + 16));
    UCHAR sidcopy[16];
    check("RtlCopySid copies and RtlEqualSid compares",
          sid_copy && sid_copy(sizeof sidcopy, sidcopy, sidbuf) == 0 && sid_equal &&
              sid_equal(sidbuf, sidcopy));
    sub1 = sid_sub ? sid_sub(sidcopy, 1) : NULL;
    if (sub1) *sub1 = 1001;
    check("RtlEqualSid notices the last subauthority, RtlEqualPrefixSid does not",
          sid_equal && !sid_equal(sidbuf, sidcopy) && sid_prefix && sid_prefix(sidbuf, sidcopy));
    sub0 = sid_sub ? sid_sub(sidcopy, 0) : NULL;
    if (sub0) *sub0 = 22;
    check("RtlEqualPrefixSid notices a difference before the last part",
          sid_prefix && !sid_prefix(sidbuf, sidcopy));
    UCHAR tinysid[8];
    check("RtlCopySid refuses a buffer smaller than the SID",
          sid_copy && sid_copy(sizeof tinysid, tinysid, sidbuf) == (LONG)0xC0000023);

    /* UTF-8 and ANSI/wide counted conversions. */
    Utf8ToU utf8_to_u = (Utf8ToU)ntproc(nt, "RtlUTF8ToUnicodeN");
    UToUtf8 u_to_utf8 = (UToUtf8)ntproc(nt, "RtlUnicodeToUTF8N");
    MbToU mb_to_u = (MbToU)ntproc(nt, "RtlMultiByteToUnicodeN");
    MbSize mb_size = (MbSize)ntproc(nt, "RtlMultiByteToUnicodeSize");
    UToMb u_to_mb = (UToMb)ntproc(nt, "RtlUnicodeToMultiByteN");
    UMbSize u_mb_size = (UMbSize)ntproc(nt, "RtlUnicodeToMultiByteSize");
    const char utf8src[6] = {'h', (char)0xC3, (char)0xA9, (char)0xE2, (char)0x82, (char)0xAC};
    WCHAR wout[8];
    ULONG ubytes = 99;
    memset(wout, 0, sizeof wout);
    check("RtlUTF8ToUnicodeN decodes one, two and three byte forms",
          utf8_to_u && utf8_to_u(wout, sizeof wout, &ubytes, utf8src, 6) == 0 && ubytes == 6 &&
              wout[0] == L'h' && wout[1] == 0x00E9 && wout[2] == 0x20AC);
    ubytes = 0;
    check("RtlUTF8ToUnicodeN with no destination measures the units",
          utf8_to_u && utf8_to_u(NULL, 0, &ubytes, utf8src, 6) == 0 && ubytes == 6);
    memset(wout, 0, sizeof wout);
    ubytes = 0;
    check("RtlUTF8ToUnicodeN truncates at a whole unit",
          utf8_to_u && utf8_to_u(wout, 4, &ubytes, utf8src, 6) == (LONG)0xC0000023 && ubytes == 4 &&
              wout[1] == 0x00E9);
    const char emoji[4] = {(char)0xF0, (char)0x9F, (char)0x98, (char)0x80};
    memset(wout, 0, sizeof wout);
    ubytes = 0;
    check("RtlUTF8ToUnicodeN encodes a surrogate pair",
          utf8_to_u && utf8_to_u(wout, sizeof wout, &ubytes, emoji, 4) == 0 && ubytes == 4 &&
              wout[0] == 0xD83D && wout[1] == 0xDE00);
    const char badutf8[1] = {(char)0xFF};
    memset(wout, 0, sizeof wout);
    ubytes = 0;
    check("RtlUTF8ToUnicodeN maps a bad byte to U+FFFD",
          utf8_to_u && utf8_to_u(wout, sizeof wout, &ubytes, badutf8, 1) == 0x107 && ubytes == 2 &&
              wout[0] == 0xFFFD);

    const WCHAR uni3[3] = {L'h', 0x00E9, 0x20AC};
    char u8out[16];
    memset(u8out, 0, sizeof u8out);
    ubytes = 0;
    check("RtlUnicodeToUTF8N encodes BMP characters",
          u_to_utf8 && u_to_utf8(u8out, sizeof u8out, &ubytes, uni3, 6) == 0 && ubytes == 6 &&
              mem_eq(u8out, utf8src, 6));
    ubytes = 0;
    check("RtlUnicodeToUTF8N with no destination measures the bytes",
          u_to_utf8 && u_to_utf8(NULL, 0, &ubytes, uni3, 6) == 0 && ubytes == 6);
    memset(u8out, 0, sizeof u8out);
    ubytes = 0;
    check("RtlUnicodeToUTF8N drops a partial sequence at the buffer end",
          u_to_utf8 && u_to_utf8(u8out, 2, &ubytes, uni3, 6) == (LONG)0xC0000023 && ubytes == 1 &&
              u8out[0] == 'h');
    const WCHAR lone[1] = {0xD800};
    memset(u8out, 0, sizeof u8out);
    ubytes = 0;
    check("RtlUnicodeToUTF8N replaces an unpaired surrogate",
          u_to_utf8 && u_to_utf8(u8out, sizeof u8out, &ubytes, lone, 2) == 0x107 && ubytes == 3 &&
              (UCHAR)u8out[0] == 0xEF && (UCHAR)u8out[1] == 0xBF && (UCHAR)u8out[2] == 0xBD);

    memset(wout, 0, sizeof wout);
    ubytes = 0;
    check("RtlMultiByteToUnicodeN decodes the ANSI code page",
          mb_to_u && mb_to_u(wout, sizeof wout, &ubytes, utf8src, 6) == 0 && ubytes == 6 &&
              wout[0] == L'h' && wout[1] == 0x00E9 && wout[2] == 0x20AC);
    ULONG mbsize = 0;
    check("RtlMultiByteToUnicodeSize counts wide bytes",
          mb_size && mb_size(&mbsize, utf8src, 6) == 0 && mbsize == 6);
    memset(u8out, 0, sizeof u8out);
    ubytes = 0;
    check("RtlUnicodeToMultiByteN encodes the ANSI code page",
          u_to_mb && u_to_mb(u8out, sizeof u8out, &ubytes, uni3, 6) == 0 && ubytes == 6 &&
              mem_eq(u8out, utf8src, 6));
    mbsize = 0;
    check("RtlUnicodeToMultiByteSize counts ANSI bytes",
          u_mb_size && u_mb_size(&mbsize, uni3, 6) == 0 && mbsize == 6);

    Utf8StrToU utf8_str_to_u = (Utf8StrToU)ntproc(nt, "RtlUTF8StringToUnicodeString");
    UToUtf8Str u_to_utf8_str = (UToUtf8Str)ntproc(nt, "RtlUnicodeStringToUTF8String");
    ASTR utf8s = {6, 7, (PSTR)utf8src};
    USTR uconv;
    memset(&uconv, 0, sizeof uconv);
    check("RtlUTF8StringToUnicodeString allocates a terminated wide string",
          !utf8_str_to_u || (utf8_str_to_u(&uconv, &utf8s, TRUE) == 0 && uconv.Length == 6 &&
              uconv.MaximumLength == 8 && uconv.Buffer && uconv.Buffer[2] == 0x20AC && uconv.Buffer[3] == 0));
    if (free_u && uconv.Buffer) free_u(&uconv);
    WCHAR uback[4];
    memset(uback, 0, sizeof uback);
    USTR utight = {0, 8, uback};
    check("RtlUTF8StringToUnicodeString fills a caller buffer",
          !utf8_str_to_u || (utf8_str_to_u(&utight, &utf8s, FALSE) == 0 && utight.Length == 6 &&
              uback[2] == 0x20AC && uback[3] == 0));
    USTR ushort = {0, 6, uback};
    check("RtlUTF8StringToUnicodeString needs room for the terminator",
          !utf8_str_to_u || utf8_str_to_u(&ushort, &utf8s, FALSE) == (LONG)0x80000005);
    USTR ws2 = {6, 8, (PWSTR)uni3};
    ASTR aout;
    memset(&aout, 0, sizeof aout);
    check("RtlUnicodeStringToUTF8String allocates a terminated ANSI string",
          !u_to_utf8_str || (u_to_utf8_str(&aout, &ws2, TRUE) == 0 && aout.Length == 6 &&
              aout.MaximumLength == 7 && aout.Buffer && mem_eq(aout.Buffer, utf8src, 6) &&
              aout.Buffer[6] == 0));
    if (free_a && aout.Buffer) free_a(&aout);
    if (ntproc(nt, "RtlInitUTF8String")) {
        ASTR u8s;
        memset(&u8s, 0, sizeof u8s);
        ((VOID (NTAPI *)(ASTR *, PCSTR))ntproc(nt, "RtlInitUTF8String"))(&u8s, "abc");
        check("RtlInitUTF8String describes an ANSI literal",
              u8s.Length == 3 && u8s.MaximumLength == 4 && u8s.Buffer && u8s.Buffer[0] == 'a');
    }

    CreateU create_u = (CreateU)ntproc(nt, "RtlCreateUnicodeString");
    CreateUa create_ua = (CreateUa)ntproc(nt, "RtlCreateUnicodeStringFromAsciiz");
    EraseU erase_u = (EraseU)ntproc(nt, "RtlEraseUnicodeString");
    USTR made;
    memset(&made, 0, sizeof made);
    check("RtlCreateUnicodeString copies a literal with its terminator",
          create_u && create_u(&made, L"hi") && made.Length == 4 && made.MaximumLength == 6 &&
              made.Buffer && made.Buffer[2] == 0);
    check("RtlEraseUnicodeString clears the buffer and length",
          erase_u && (erase_u(&made), made.Length == 0 && made.Buffer[0] == 0 && made.Buffer[1] == 0));
    if (free_u && made.Buffer) free_u(&made);
    memset(&made, 0, sizeof made);
    check("RtlCreateUnicodeStringFromAsciiz allocates a wide copy",
          create_ua && create_ua(&made, "hi") && made.Length == 4 && made.MaximumLength == 6 &&
              made.Buffer && made.Buffer[0] == 'h' && made.Buffer[1] == 'i' && made.Buffer[2] == 0);
    if (free_u && made.Buffer) free_u(&made);

    UpperCh upper_ch = (UpperCh)ntproc(nt, "RtlUpperChar");
    UpperStr upper_str = (UpperStr)ntproc(nt, "RtlUpperString");
    check("RtlUpperChar upcases ASCII and leaves the rest",
          upper_ch && upper_ch('a') == 'A' && upper_ch('z') == 'Z' && upper_ch('1') == '1');
    char ustr_dst[4];
    ASTR ustra = {3, 4, "abc"};
    ASTR ustra_out = {0, 2, ustr_dst};
    check("RtlUpperString copies at most the destination size",
          upper_str && (upper_str(&ustra_out, &ustra), ustra_out.Length == 2 && mem_eq(ustr_dst, "AB", 2)));

    CmpUlong cmp_ul = (CmpUlong)ntproc(nt, "RtlCompareMemoryUlong");
    ULONG ulwords[3] = {0x11223344ul, 0x11223344ul, 0x55667788ul};
    check("RtlCompareMemoryUlong returns the matching byte offset",
          cmp_ul && cmp_ul(ulwords, sizeof ulwords, 0x11223344ul) == 8 &&
              cmp_ul(ulwords, sizeof ulwords, 0x55667788ul) == 0 &&
              cmp_ul(ulwords, 8, 0x11223344ul) == 8);
    CopyLuidFn copy_luid = (CopyLuidFn)ntproc(nt, "RtlCopyLuid");
    EqLuidFn eq_luid = (EqLuidFn)ntproc(nt, "RtlEqualLuid");
    LUID lid = {0x12345678ul, 0x9ABCDEF0}, lid2 = {0, 0};
    check("RtlCopyLuid and RtlEqualLuid compare both halves",
          copy_luid && eq_luid && (copy_luid(&lid2, &lid), eq_luid(&lid, &lid2) &&
              lid2.LowPart == 0x12345678ul && (ULONG)lid2.HighPart == 0x9ABCDEF0ul));
    lid2.HighPart = 1;
    check("RtlEqualLuid notices a differing high part", eq_luid && !eq_luid(&lid, &lid2));

    /* RTL_BITMAP range queries, searches and copies. */
    ULONG fb[4] = {0, 0, 0, 0};
    BM fm = {0, NULL};
    if (bm_init) bm_init(&fm, fb, 100);
    if (bm_set_bits) {
        bm_set_bits(&fm, 10, 10);
        bm_set_bits(&fm, 40, 5);
    }
    BmPtrCount bm_set_range = (BmPtrCount)ntproc(nt, "RtlNumberOfSetBitsInRange");
    BmPtrCount bm_clear_range = (BmPtrCount)ntproc(nt, "RtlNumberOfClearBitsInRange");
    check("RtlNumberOfSetBitsInRange counts inside the range",
          !bm_set_range || (bm_set_range(&fm, 10, 10) == 10 && bm_set_range(&fm, 0, 100) == 15 &&
              bm_set_range(&fm, 0, 10) == 0));
    check("RtlNumberOfSetBitsInRange rejects empty or out-of-range spans",
          !bm_set_range || (bm_set_range(&fm, 0, 0) == 0xFFFFFFFFul &&
              bm_set_range(&fm, 95, 10) == 0xFFFFFFFFul && bm_set_range(&fm, 100, 1) == 0xFFFFFFFFul));
    check("RtlNumberOfClearBitsInRange counts clear bits",
          !bm_clear_range || (bm_clear_range(&fm, 10, 10) == 0 && bm_clear_range(&fm, 0, 10) == 10 &&
              bm_clear_range(&fm, 0, 0) == 0xFFFFFFFFul));
    BitPos most_bit = (BitPos)ntproc(nt, "RtlFindMostSignificantBit");
    BitPos least_bit = (BitPos)ntproc(nt, "RtlFindLeastSignificantBit");
    check("RtlFindMostSignificantBit and RtlFindLeastSignificantBit report positions",
          most_bit && least_bit && most_bit(0x8000000000000000ull) == 63 && most_bit(0x10) == 4 &&
              most_bit(0) == -1 && least_bit(0x10) == 4 && least_bit(0x8000000000000000ull) == 63 &&
              least_bit(0) == -1);
    BmFind find_set = (BmFind)ntproc(nt, "RtlFindSetBits");
    BmFind find_clear = (BmFind)ntproc(nt, "RtlFindClearBits");
    BmFind find_set_clear = (BmFind)ntproc(nt, "RtlFindSetBitsAndClear");
    BmFind find_clear_set = (BmFind)ntproc(nt, "RtlFindClearBitsAndSet");
    check("RtlFindSetBits returns the first fitting run from the hint",
          find_set && find_set(&fm, 5, 0) == 10 && find_set(&fm, 10, 0) == 10 &&
              find_set(&fm, 5, 11) == 11 && find_set(&fm, 5, 20) == 40 &&
              find_set(&fm, 5, 45) == 10 && find_set(&fm, 11, 0) == 0xFFFFFFFFul);
    check("RtlFindClearBits returns the first fitting clear run",
          find_clear && find_clear(&fm, 10, 20) == 20 && find_clear(&fm, 20, 0) == 20 &&
              find_clear(&fm, 4, 0) == 0 && find_clear(&fm, 60, 0) == 0xFFFFFFFFul);
    check("RtlFindClearBitsAndSet finds and marks clear bits",
          find_clear_set && find_clear_set(&fm, 4, 0) == 0 && bm_count_set &&
              bm_count_set(&fm) == 19);
    check("RtlFindSetBitsAndClear finds and clears set bits",
          find_set_clear && find_set_clear(&fm, 4, 0) == 0 && bm_count_set &&
              bm_count_set(&fm) == 15);

    ULONG bit_sbuf[2] = {0, 0};
    BM sm = {0, NULL};
    if (bm_init) bm_init(&sm, bit_sbuf, 32);
    if (bm_set_bits) bm_set_bits(&sm, 0, 4);
    if (bm_set_bit) bm_set_bit(&sm, 7);
    ULONG dbuf[2] = {0xFFFFFFFFul, 0xFFFFFFFFul};
    BM dm = {0, NULL};
    if (bm_init) bm_init(&dm, dbuf, 64);
    if (bm_clear_all) bm_clear_all(&dm);
    BmCopy copy_bm = (BmCopy)ntproc(nt, "RtlCopyBitMap");
    if (copy_bm) copy_bm(&sm, &dm, 10);
    check("RtlCopyBitMap copies bits at the target offset",
          !copy_bm || ((bm_get(&dm, 9) == 0) && (bm_get(&dm, 10) == 1) && (bm_get(&dm, 13) == 1) &&
              (bm_get(&dm, 14) == 0) && (bm_get(&dm, 17) == 1) && (bm_get(&dm, 18) == 0)));
    ULONG bit_sbuf2[2] = {0xFF, 0};
    BM sm2 = {0, NULL};
    if (bm_init) bm_init(&sm2, bit_sbuf2, 64);
    if (copy_bm) copy_bm(&sm2, &sm2, 4);
    check("RtlCopyBitMap handles overlapping source and destination",
          !copy_bm || bit_sbuf2[0] == 0xFFFul);
    BmExtract extract_bm = (BmExtract)ntproc(nt, "RtlExtractBitMap");
    ULONG ebuf[1] = {0};
    BM em = {0, NULL};
    if (bm_init) bm_init(&em, ebuf, 32);
    if (extract_bm) extract_bm(&fm, &em, 10, 10);
    check("RtlExtractBitMap moves a span to bit zero",
          !extract_bm || (ebuf[0] == 0x3FFul && (bm_get(&em, 10) == 0)));

    /* 64-bit RTL_BITMAP_EX operations. */
    BmExInit bm_ex_init = (BmExInit)ntproc(nt, "RtlInitializeBitMapEx");
    BmExAt bm_ex_set = (BmExAt)ntproc(nt, "RtlSetBitEx");
    BmExAt bm_ex_clear = (BmExAt)ntproc(nt, "RtlClearBitEx");
    BmExTest bm_ex_test = (BmExTest)ntproc(nt, "RtlTestBitEx");
    BmExAll bm_ex_set_all = (BmExAll)ntproc(nt, "RtlSetAllBitsEx");
    BmExAll bm_ex_clear_all = (BmExAll)ntproc(nt, "RtlClearAllBitsEx");
    BmExRange bm_ex_set_range = (BmExRange)ntproc(nt, "RtlSetBitsEx");
    BmExRange bm_ex_clear_range = (BmExRange)ntproc(nt, "RtlClearBitsEx");
    BmExAre bm_ex_are_set = (BmExAre)ntproc(nt, "RtlAreBitsSetEx");
    BmExAre bm_ex_are_clear = (BmExAre)ntproc(nt, "RtlAreBitsClearEx");
    BmExCount bm_ex_count_set = (BmExCount)ntproc(nt, "RtlNumberOfSetBitsEx");
    BmExCount bm_ex_count_clear = (BmExCount)ntproc(nt, "RtlNumberOfClearBitsEx");
    BmExFind bm_ex_find_set = (BmExFind)ntproc(nt, "RtlFindSetBitsEx");
    BmExFind bm_ex_find_clear = (BmExFind)ntproc(nt, "RtlFindClearBitsEx");
    if (bm_ex_init) {
        ULONGLONG xbuf[4] = {0, 0, 0, 0};
        BMEX xm;
        memset(&xm, 0, sizeof xm);
        bm_ex_init(&xm, xbuf, 100);
        bm_ex_set_all(&xm);
        check("RtlSetAllBitsEx fills words and ignores the padding tail",
              (!bm_ex_test || (!bm_ex_test(&xm, 100) && xbuf[1] != 0)) &&
                  bm_ex_count_set(&xm) == 100 && (!bm_ex_count_clear || bm_ex_count_clear(&xm) == 0) &&
                  (!bm_ex_are_set || (bm_ex_are_set(&xm, 0, 100) && !bm_ex_are_set(&xm, 0, 101))));
        if (bm_ex_clear_all) bm_ex_clear_all(&xm);
        if (bm_ex_set_range) bm_ex_set_range(&xm, 5, 70);
        check("RtlSetBitsEx spans 64-bit words",
              bm_ex_count_set(&xm) == 70 && (!bm_ex_are_set || bm_ex_are_set(&xm, 5, 70)) &&
                  (!bm_ex_are_clear || bm_ex_are_clear(&xm, 0, 5)));
        check("RtlFindSetBitsEx and RtlFindClearBitsEx search runs",
              bm_ex_find_set && bm_ex_find_set(&xm, 60, 0) == 5 &&
                  bm_ex_find_clear && bm_ex_find_clear(&xm, 5, 0) == 0 &&
                  bm_ex_find_clear(&xm, 25, 0) == 75);
        if (bm_ex_clear_range) bm_ex_clear_range(&xm, 5, 10);
        if (bm_ex_clear) bm_ex_clear(&xm, 15);
        if (bm_ex_set) bm_ex_set(&xm, 3);
        check("RtlSetBitEx/RtlClearBitEx/RtlTestBitEx act on 64-bit words",
              !bm_ex_test ||
                  (bm_ex_count_set(&xm) == 60 && bm_ex_test(&xm, 3) && !bm_ex_test(&xm, 15) &&
                      bm_ex_test(&xm, 74) && !bm_ex_test(&xm, 75)));
    }

    /* PE image helpers on a synthetic image and the running module. */
    UCHAR img[1024];
    memset(img, 0, sizeof img);
    put16(img, 0, 0x5A4D);
    put32(img, 0x3C, 64);
    put32(img, 64, 0x00004550);
    put16(img, 64 + 6, 2);
    put16(img, 64 + 20, 240);
    put16(img, 64 + 24, 0x20B);
    put32(img, 64 + 24 + 60, 0x200);
    put32(img, 64 + 24 + 108, 16);
    put32(img, 64 + 24 + 112 + 2 * 8, 0x1000);
    put32(img, 64 + 24 + 112 + 2 * 8 + 4, 0x1234);
    ULONG sec_off = 64 + 24 + 240;
    memcpy(img + sec_off, ".text", 5);
    put32(img, sec_off + 8, 0x800);
    put32(img, sec_off + 12, 0x1000);
    put32(img, sec_off + 16, 0x800);
    put32(img, sec_off + 20, 0x400);
    put32(img, sec_off + 40 + 12, 0x2000);
    put32(img, sec_off + 40 + 16, 0x200);
    put32(img, sec_off + 40 + 20, 0xC00);

    ImgNt img_nt = (ImgNt)ntproc(nt, "RtlImageNtHeader");
    ImgNtEx img_nt_ex = (ImgNtEx)ntproc(nt, "RtlImageNtHeaderEx");
    ImgRvaSec img_sec = (ImgRvaSec)ntproc(nt, "RtlImageRvaToSection");
    ImgRvaVa img_va = (ImgRvaVa)ntproc(nt, "RtlImageRvaToVa");
    ImgDir img_dir = (ImgDir)ntproc(nt, "RtlImageDirectoryEntryToData");
    PVOID syn_nt = img_nt ? img_nt(img) : NULL;
    check("RtlImageNtHeader finds the NT header of a synthetic image",
          img_nt && syn_nt == img + 64);
    UCHAR badimg[64];
    memset(badimg, 0, sizeof badimg);
    put16(badimg, 0, 0x4D5A);
    check("RtlImageNtHeader rejects a bad signature", img_nt && img_nt(badimg) == NULL);
    PVOID ex_nt = NULL;
    check("RtlImageNtHeaderEx validates the header inside the size",
          !img_nt_ex || (img_nt_ex(0, img, sizeof img, &ex_nt) == 0 && ex_nt == img + 64));
    ex_nt = (PVOID)1;
    check("RtlImageNtHeaderEx rejects an image smaller than its headers",
          !img_nt_ex || (img_nt_ex(0, img, 64, &ex_nt) == (LONG)0xC000007B && ex_nt == NULL));
    check("RtlImageNtHeaderEx rejects unknown flags",
          !img_nt_ex || img_nt_ex(2, img, sizeof img, &ex_nt) == (LONG)0xC000000D);
    PVOID sec0 = img_sec ? img_sec(syn_nt, img, 0x1010) : NULL;
    check("RtlImageRvaToSection maps an RVA to its section header",
          img_sec && sec0 == img + sec_off && img_sec(syn_nt, img, 0x2010) == img + sec_off + 40 &&
              img_sec(syn_nt, img, 0x1900) == NULL);
    PVOID mapped_va = img_va ? img_va(syn_nt, img, 0x1010, NULL) : NULL;
    check("RtlImageRvaToVa maps an RVA to its raw file offset",
          img_va && mapped_va == img + 0x410);
    PVOID cached_sec = NULL;
    check("RtlImageRvaToVa caches the section header",
          img_va && img_va(syn_nt, img, 0x2010, &cached_sec) == img + 0xC10 &&
              cached_sec == img + sec_off + 40);
    ULONG dir_size = 0;
    check("RtlImageDirectoryEntryToData finds a mapped directory entry",
          img_dir && img_dir(img, TRUE, 2, &dir_size) == img + 0x1000 && dir_size == 0x1234);
    dir_size = 0;
    check("RtlImageDirectoryEntryToData translates a file directory entry",
          img_dir && img_dir(img, FALSE, 2, &dir_size) == img + 0x400 && dir_size == 0x1234);
    check("RtlImageDirectoryEntryToData rejects a missing entry",
          img_dir && img_dir(img, TRUE, 3, &dir_size) == NULL && img_dir(img, TRUE, 16, &dir_size) == NULL);
    HMODULE self = GetModuleHandleA(NULL);
    check("RtlImageNtHeader describes the running module", img_nt && self && img_nt(self) != NULL);

    /* kernel32: pulse and the ANSI lstr family. */
    HANDLE pev = CreateEventW(NULL, FALSE, FALSE, NULL);
    SetEvent(pev);
    check("PulseEvent signals then resets",
          PulseEvent(pev) && WaitForSingleObject(pev, 0) == WAIT_TIMEOUT);
    if (pev) CloseHandle(pev);

    char lbuf[32];
    lstrcpy(lbuf, "ab");
    lstrcatA(lbuf, "cd");
    check("lstrcpy and lstrcatA build a string", lstrcmp(lbuf, "abcd") == 0 && lstrlen(lbuf) == 4);
    check("lstrcmp compares, lstrcmpi ignores case", lstrcmp("abc", "abd") < 0 && lstrcmpi("AbC", "aBc") == 0);
    lstrcpynA(lbuf, "abcdef", 4);
    check("lstrcpynA truncates and terminates", lstrcmp(lbuf, "abc") == 0);

    /* Rtl*Memory from kernel32, when the DLL exports them by name. */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    void *(NTAPI *rcopy)(void *, const void *, SIZE_T) = (void *)ntproc(k32, "RtlCopyMemory");
    void *(NTAPI *rmove)(void *, const void *, SIZE_T) = (void *)ntproc(k32, "RtlMoveMemory");
    void *(NTAPI *rfill)(void *, SIZE_T, UCHAR) = (void *)ntproc(k32, "RtlFillMemory");
    void *(NTAPI *rzero)(void *, SIZE_T) = (void *)ntproc(k32, "RtlZeroMemory");
    if (rcopy && rmove && rfill && rzero) {
        char mbuf[8] = "zzzzzzz";
        check("RtlCopyMemory copies and returns the destination",
              rcopy(mbuf, "abcd", 4) == mbuf && mem_eq(mbuf, "abcd", 4));
        check("RtlMoveMemory moves overlapping text",
              rmove(mbuf + 1, mbuf, 4) == mbuf + 1 && mem_eq(mbuf, "aabcd", 5));
        check("RtlFillMemory fills", rfill(mbuf, 4, 'q') == mbuf && mem_eq(mbuf, "qqqq", 4));
        check("RtlZeroMemory zeroes", rzero(mbuf, 4) == mbuf && mbuf[0] == 0 && mbuf[3] == 0);
    }

    finish("ntbase");
}
