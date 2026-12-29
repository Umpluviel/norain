// Run in an isolated profile and exercise the installer against a real CLI
// core controlled by the console-only desktop and frontend fixtures.
using System;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;

static class DesktopHandoffTests {
    static Setup.Launch Ready(string dir,string config){
        for(int i=0;i<120;i++){
            if(File.Exists(Path.Combine(config,"status.json"))){
                var node=Setup.Launch.Find(dir,config);
                if(node!=null&&node.Desktop&&node.Login)return node;
            }
            Thread.Sleep(100);
        }
        throw new Exception("Isolated desktop did not start");
    }
    public static int Main(string[] args){
        string root=args[0],dir=Path.Combine(root,"Desktop fixture"),config=Path.Combine(root,"seed");
        if(!Path.GetFileName(root).StartsWith("NorainSetup-"))return 2;
        Action install=()=>Setup.Extract(dir,config,(n,s)=>{},undo=>{});
        try{
            install();
            File.WriteAllText(Path.Combine(dir,".test-desktop-only"),"fixture");
            var port=new TcpListener(IPAddress.Loopback,0);
            port.Start();
            string addr=port.LocalEndpoint.ToString();
            port.Stop();
            var cmd="-dir \""+config+"\" -login -loopback -family 4 -listen "+addr;
            using(var original=Process.Start(new ProcessStartInfo(Path.Combine(dir,"Norain-Desktop.exe"),cmd){
                UseShellExecute=false,CreateNoWindow=true
            })){
                var before=Ready(dir,config);
                if(before.AppPid!=original.Id)throw new Exception("Wrong original process");
                install();
                var after=Ready(dir,config);
                if(!original.HasExited||before.Pid==after.Pid||!before.Matches(after)||!after.Tray||
                    File.ReadAllText(Path.Combine(dir,".test-restore-mode"))!="tray")
                    throw new Exception("Desktop handoff changed launch mode");
                if(File.ReadAllText(Path.Combine(config,"desktop-reconnect"))!="off")
                    throw new Exception("Reconnect preference changed");
            }
            Console.WriteLine("PASS isolated desktop process chain, original flags, login and tray restoration");
            return 0;
        }catch(Exception e){Console.Error.WriteLine(e);return 1;}
        finally{
            var node=Setup.Launch.Find(dir,config);
            if(node!=null)node.Stop(Path.Combine(dir,"norain3.exe"),dir,config);
        }
    }
}
