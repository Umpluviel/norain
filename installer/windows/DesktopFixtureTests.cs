// Console-only fixture. It reproduces the desktop -> frontend -> core process
// ancestry and lifetime without starting WinForms, logging in or opening a TUN.
using System;
using System.Diagnostics;
using System.IO;
using System.Linq;

static class DesktopFixture {
    public static int Main(string[] args){
        string dir=AppDomain.CurrentDomain.BaseDirectory;
        if(!File.Exists(Path.Combine(dir,".test-desktop-only"))||args.Length<3||args[0]!="-dir"||!args.Contains("-loopback"))
            return 2;
        bool host=Path.GetFileName(Environment.GetCommandLineArgs()[0]).Equals("frontend.exe",StringComparison.OrdinalIgnoreCase);
        string command="-dir \""+args[1]+"\" "+(host?"desktop-host ":"-login ")+string.Join(" ",args.Skip(2).Where(x=>x!="-login"));
        if(!host)File.WriteAllText(Path.Combine(dir,".test-restore-mode"),Environment.GetEnvironmentVariable("NORAIN_UPGRADE_RESTORE")??"initial");
        var info=new ProcessStartInfo(Path.Combine(dir,host?"norain3.exe":"frontend.exe"),command){
            UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true
        };
        using(var child=Process.Start(info)){
            if(!child.WaitForExit(120000)){child.StandardInput.Close();return 3;}
            return child.ExitCode;
        }
    }
}
