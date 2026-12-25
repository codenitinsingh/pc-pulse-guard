' Optional silent launcher wrapper (PCPulseGuard.exe itself already compiles with -H=windowsgui for zero console flash).
Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")
scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
appExe = fso.BuildPath(fso.GetParentFolderName(scriptDir), "PCPulseGuard.exe")
If fso.FileExists(appExe) Then
  shell.Run """" & appExe & """", 0, False
End If
