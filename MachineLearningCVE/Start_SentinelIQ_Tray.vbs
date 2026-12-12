Set fso = CreateObject("Scripting.FileSystemObject")
Set shell = CreateObject("WScript.Shell")
scriptDir = fso.GetParentFolderName(WScript.ScriptFullName)
repoDir = fso.GetParentFolderName(scriptDir)
pythonw = repoDir & "\venv\Scripts\pythonw.exe"
If Not fso.FileExists(pythonw) Then pythonw = "pythonw.exe"
trayScript = scriptDir & "\tray_monitor.py"
shell.Run """" & pythonw & """ """ & trayScript & """", 0, False
