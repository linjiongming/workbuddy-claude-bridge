Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
base = fso.GetParentFolderName(WScript.ScriptFullName)
sh.CurrentDirectory = base

' 1) 确保 config.json 里的 accounts.atRestKeys 可用（WorkBuddy 升级后 keyId 会变）
'    纯文本密钥检查秒级返回；只有密钥失效时才会去扫 WorkBuddy 进程内存
syncScript = fso.BuildPath(fso.GetParentFolderName(base), "scripts\sync-at-rest-key.py")
If fso.FileExists(syncScript) Then
  sh.Run "cmd /c python """ & syncScript & """ >> """ & base & "\data\logs\key-sync.log"" 2>&1", 0, True
End If

' 2) 已有一个网关在监听就不重复启动
If AlreadyRunning() Then
  WScript.Quit 0
End If

' 3) 前台拉起 node（没有窗口），脚本本身随网关一起常驻
sh.Run "node src/server.ts", 0, False

Function AlreadyRunning()
  Dim svc, http
  AlreadyRunning = False
  On Error Resume Next
  Set svc = GetObject("winmgmts:\\.\root\cimv2")
  Set http = svc.ExecQuery("SELECT CommandLine FROM Win32_Process WHERE Name='node.exe'")
  For Each p in http
    If Not IsNull(p.CommandLine) Then
      If InStr(LCase(p.CommandLine), "src/server.ts") > 0 Then
        AlreadyRunning = True
      End If
    End If
  Next
  On Error Goto 0
End Function
