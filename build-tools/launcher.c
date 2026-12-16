// OpenFilm 135i portable launcher. All paths are relative to the launcher.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
static WCHAR root[32768], exe[32768], command[32768];
int WINAPI WinMain(HINSTANCE a,HINSTANCE b,LPSTR c,int d) {
    DWORD n=GetModuleFileNameW(NULL,root,32768);
    if(!n||n>32000) goto failed;
    while(n && root[n-1]!=L'\\') n--;
    if(!n) goto failed;
    root[n]=0;
    lstrcpyW(exe,root);
    lstrcatW(exe,L"runtime\\pythonw.exe");
    lstrcpyW(command,L"\"");
    lstrcatW(command,exe);
    lstrcatW(command,L"\" -B \"");
    lstrcatW(command,root);
    lstrcatW(command,L"app\\start.py\"");
    static STARTUPINFOW si;
    static PROCESS_INFORMATION pi;
    si.cb=sizeof(si);
    if(!CreateProcessW(exe,command,NULL,NULL,FALSE,0,NULL,root,&si,&pi))goto failed;
    CloseHandle(pi.hThread);
    WaitForSingleObject(pi.hProcess,INFINITE);
    DWORD result=1;
    GetExitCodeProcess(pi.hProcess,&result);
    CloseHandle(pi.hProcess);
    if(result==0) ExitProcess(0);
failed:
    MessageBoxW(NULL,L"OpenFilm could not start or exited unexpectedly. Extract the entire ZIP and run Check-OpenFilm.bat for an offline diagnostic.",L"OpenFilm 135i",MB_ICONERROR);
    ExitProcess(1);
}
