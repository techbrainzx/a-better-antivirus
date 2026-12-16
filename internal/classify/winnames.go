package classify

// Windows' name lists, built on every system (rules_windows.go uses them as
// lolbins and runtimes; on macOS and Linux those are other lists) so tests
// run anywhere can feed them to the rules that change with them. A rule
// tested here only with the Mac's or Linux's empty lolbins never saw what
// Windows' list does to it: ScriptHost is every lolbin there, findstr and
// certutil too, and a guard on it silently switched the lolbin-asks-its-
// launcher rule off on Windows only (the PC test's first Windows run of the
// engine's tests, 2026-12-10). See winnames_test.go.

// winLolbins are Windows programs that are suspicious by name.
var winLolbins = set(
	"powershell.exe", "powershell_ise.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
	"mshta.exe", "rundll32.exe", "regsvr32.exe", "msbuild.exe", "installutil.exe", "regasm.exe",
	"regsvcs.exe", "certutil.exe", "bitsadmin.exe", "curl.exe", "tar.exe", "forfiles.exe",
	"cmstp.exe", "wmic.exe", "xcopy.exe", "robocopy.exe", "findstr.exe", "msxsl.exe", "hh.exe",
	"pcalua.exe", "scriptrunner.exe", "msdt.exe", "esentutl.exe", "expand.exe", "makecab.exe",
	// Windows tools that copy, print out or upload whatever file they're given:
	// a stealer that never opens a file itself has one of these do it.
	"extrac32.exe", "replace.exe", "print.exe", "diantz.exe", "certreq.exe", "clip.exe", "sort.exe",
	"ftp.exe", "scp.exe", "sftp.exe", "ssh.exe", "wsl.exe", "bash.exe",
	// Small console tools that loaders hollow out and run inside.
	"more.com", "choice.exe", "mavinject.exe",
	// .NET Framework tools that stealers (RedLine, AgentTesla, Lumma…) hollow
	// out and run inside, so their reads look like a Microsoft-signed program.
	"applaunch.exe", "vbc.exe", "csc.exe", "jsc.exe", "aspnet_compiler.exe", "addinprocess.exe",
	"addinprocess32.exe", "addinutil.exe", "cvtres.exe", "caspol.exe", "ilasm.exe", "ieexec.exe",
)

// winRuntimes are Windows' script runtimes: what they do depends on the
// script they run.
var winRuntimes = set(
	"python.exe", "pythonw.exe", "py.exe", "pyw.exe", "node.exe", "java.exe", "javaw.exe",
	"ruby.exe", "rubyw.exe", "perl.exe", "php.exe", "bun.exe", "deno.exe", "autoit3.exe",
	"autohotkey.exe", "autohotkey64.exe", "autohotkeyu64.exe", "dotnet.exe", "lua.exe", "tclsh.exe", "wish.exe",
	"autoit3_x64.exe", "luajit.exe", "electron.exe", "nw.exe",
)
