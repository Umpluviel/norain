using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Management;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;

sealed partial class Setup {
    // No control token or proxy credentials are persisted in the transaction.
    public sealed class Health {
        public string state {get;set;}
        public string ip {get;set;}
        public string device_id {get;set;}
        public string owner_id {get;set;}
        public ulong roster_version {get;set;}
        public string verification {get;set;}
        public int pid {get;set;}
        public int peers_online {get;set;}
        public bool exit_ready {get;set;}
        public bool proxy_active {get;set;}
        public bool provider_active {get;set;}
        public bool system {get;set;}
        public string policy_sha256 {get;set;}
        public int jobs {get;set;}
        // probe.exe and the optional policy always live in the same private
        // staging directory. The sealed journal stores only the digest, never
        // a path supplied by a core, a user rule or an exit credential.
        static string PolicyPath(string tool){
            return Path.Combine(Path.GetDirectoryName(tool),"proxy-policy.json");
        }
        internal static string SavePolicy(string tool){
            string path=PolicyPath(tool);
            if(File.Exists(path)||Directory.Exists(path))throw new IOException("升级策略暂存路径已存在，拒绝覆盖。");
            return " -save-policy "+Quote(path);
        }
        internal string RestorePolicy(string tool){
            if(String.IsNullOrEmpty(policy_sha256))return "";
            string path=PolicyPath(tool);
            if(policy_sha256.Length!=64||!policy_sha256.All(Uri.IsHexDigit)||!File.Exists(path)||
               !Same(Digest(path),policy_sha256))
                throw new IOException("原代理策略副本缺失或摘要不符，已中止自动恢复。");
            return " -restore-policy "+Quote(path)+" -policy-sha256 "+policy_sha256;
        }
        public void Match(Health current) {
            if(current==null || String.IsNullOrEmpty(state) || state!=current.state ||
                ip!=current.ip || device_id!=current.device_id || owner_id!=current.owner_id ||
                roster_version>current.roster_version)
                throw new IOException("设备身份、网络、虚拟地址或成员版本与升级前不符。");
        }
    }
    static string Quote(string value){
        var b=new StringBuilder("\""); int n=0;
        foreach(char ch in value){
            if(ch=='\\'){n++;continue;}
            b.Append('\\',ch=='"'?2*n+1:n);b.Append(ch);n=0;
        }
        return b.Append('\\',2*n).Append('"').ToString();
    }
    static ProcessStartInfo Command(string exe,string arguments){
        return new ProcessStartInfo(exe,arguments){
            WorkingDirectory=Path.GetDirectoryName(exe),UseShellExecute=false,CreateNoWindow=true
        };
    }
    static string Cli(string exe,string config,string command){
        var info=Command(exe,"-dir "+Quote(config)+" "+command);
        info.RedirectStandardOutput=info.RedirectStandardError=true;
        info.StandardOutputEncoding=info.StandardErrorEncoding=Utf8;
        using(var p=Process.Start(info)){
            var output=p.StandardOutput.ReadToEndAsync();
            var message=p.StandardError.ReadToEndAsync();
            if(!p.WaitForExit(45000)){
                // This is our short-lived CLI request, never the user's core.
                try{p.Kill();}catch(InvalidOperationException){}
                throw new IOException("升级检查或交接超时，未强制终止节点。");
            }
            if(p.ExitCode!=0)throw new IOException("升级预检未通过或本地交接失败。\n"+message.Result.Trim());
            return output.Result;
        }
    }
    static Health Inspect(string exe,string config,string type){
        var h=new JavaScriptSerializer().Deserialize<Health>(Cli(exe,config,"upgrade "+type+" -json"));
        if(h==null||String.IsNullOrEmpty(h.state)||h.state=="unknown")throw new IOException("候选程序未返回有效的设备状态。");
        return h;
    }
    [DllImport("iphlpapi.dll")]
    static extern uint GetExtendedTcpTable(IntPtr table, ref int length, bool order, int family, int tableClass, int reserved);
    [DllImport("shell32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern IntPtr CommandLineToArgvW(string command,out int count);
    [DllImport("kernel32.dll")]
    static extern IntPtr LocalFree(IntPtr ptr);
    [DllImport("advapi32.dll",SetLastError=true)]
    static extern bool OpenProcessToken(IntPtr process,int access,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)]
    static extern bool GetTokenInformation(IntPtr token,int type,out int elevation,int size,out int length);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);

    // Strictly identify the owner of the exact loopback listener. 3.0.0 and
    // 3.0.1 did not include the PID in control.key. Never guess by image name.
    public sealed class ControlAddress { public string Addr {get;set;} public int PID {get;set;} }
    static int Listener(string config){
        string path=Path.Combine(config,"control.key");
        if(!File.Exists(path))return 0;
        if(new FileInfo(path).Length>4096||(File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)
            throw new IOException("control.key 类型或长度异常。");
        ControlAddress ep;
        try{ep=new JavaScriptSerializer().Deserialize<ControlAddress>(File.ReadAllText(path,Utf8));}
        catch(Exception){throw new IOException("control.key 无法读取。");}
        ushort port;
        const string loopback="127.0.0.1:";
        if(ep==null||ep.Addr==null||!ep.Addr.StartsWith(loopback,StringComparison.Ordinal)||
           !UInt16.TryParse(ep.Addr.Substring(loopback.Length),out port)||port==0)
            throw new IOException("control.key 中的本机控制地址无效。");
        int size=0;
        for(int tries=0;tries<5;tries++){
            var buffer=size==0?IntPtr.Zero:Marshal.AllocHGlobal(size);
            try{
                uint rc=GetExtendedTcpTable(buffer,ref size,false,2,3,0); // TCP_TABLE_OWNER_PID_LISTENER
                if(rc==122)continue;
                if(rc!=0||buffer==IntPtr.Zero)break;
                int n=Marshal.ReadInt32(buffer);
                for(int i=0;i<n;i++){
                    int at=4+i*24;
                    if(Marshal.ReadInt32(buffer,at+4)!=0x0100007f)continue;
                    if(Marshal.ReadByte(buffer,at+8)*256+Marshal.ReadByte(buffer,at+9)!=port)continue;
                    int pid=Marshal.ReadInt32(buffer,at+20);
                    if(pid<=0||ep.PID!=0&&ep.PID!=pid)throw new IOException("control.key 进程与控制端口归属不符。");
                    return pid;
                }
                return 0;
            }finally{if(buffer!=IntPtr.Zero)Marshal.FreeHGlobal(buffer);}
        }
        throw new IOException("无法核实 control.key 监听端口的归属。");
    }
    static bool Elevated(Process process){
        IntPtr token;
        if(!OpenProcessToken(process.Handle,8,out token))throw new IOException("无法核实节点运行账户，请先手动退出节点。");
        try{
            using(var identity=new WindowsIdentity(token))
            using(var self=WindowsIdentity.GetCurrent()){
                if(!identity.User.Equals(self.User))throw new IOException("节点不属于本账户。");
            }
            int value,length;
            if(!GetTokenInformation(token,20,out value,4,out length))throw new IOException("无法核实节点权限。");
            return value!=0;
        }finally{CloseHandle(token);}
    }
    static string[] ProcessArgs(int pid,out int parent){
        using(var query=new ManagementObjectSearcher("SELECT ParentProcessId,CommandLine FROM Win32_Process WHERE ProcessId="+pid))
        using(var data=query.Get()){
            foreach(ManagementObject item in data){
                parent=Convert.ToInt32(item["ParentProcessId"]);
                var cmd=(string)item["CommandLine"];
                if(String.IsNullOrEmpty(cmd))break;
                int count;
                IntPtr ptr=CommandLineToArgvW(cmd,out count);
                if(ptr==IntPtr.Zero)break;
                try{
                    return Enumerable.Range(1,count-1).Select(i=>Marshal.PtrToStringUni(Marshal.ReadIntPtr(ptr,i*IntPtr.Size))).ToArray();
                }finally{LocalFree(ptr);}
            }
        }
        throw new IOException("无法取得原启动参数，请先手动退出节点。");
    }
    public sealed class Launch {
        public string[] Options {get;set;}
        public bool Desktop {get;set;}
        public bool Login {get;set;}
        public bool Tray {get;set;}
        public bool ExplicitDefault {get;set;}
        public int Pid {get;set;}
        public int AppPid {get;set;}
        public long Started {get;set;}
        public bool Admin {get;set;}
        public string Image(string dir){return Path.Combine(dir,Desktop?DesktopExe:"norain3.exe");}
        public bool Matches(Launch other){
            return other!=null&&Desktop==other.Desktop&&Login==other.Login&&Admin==other.Admin&&Options.SequenceEqual(other.Options);
        }
        internal void Parse(string[] args,string installed,string config){
            int i=0;
            string profile=installed;
            bool haveDir=false;
            ExplicitDefault=false;
            while(i<args.Length){
                if(args[i]=="--"){i++;break;}
                if(!args[i].StartsWith("-",StringComparison.Ordinal))break;
                string option=args[i++];
                int eq=option.IndexOf('=');
                string key=eq<0?option:option.Substring(0,eq);
                if(eq<0&&i>=args.Length)throw new IOException("启动参数缺少值。");
                string value=eq<0?args[i++]:option.Substring(eq+1);
                if(key=="-dir"||key=="--dir"){
                    if(haveDir)throw new IOException("启动参数包含多个设备目录。");
                    // The installer's cwd is unrelated to that of the original process.
                    if(!Path.IsPathRooted(value)||Path.GetPathRoot(value).Length<3)
                        throw new IOException("原进程使用相对配置路径，请先正常退出节点，再按原配置的绝对路径升级。");
                    profile=value;haveDir=true;
                }else if(key=="-network"||key=="--network"){
                    if(value!="default"||ExplicitDefault)
                        throw new IOException("只支持主网络交接，请先正常退出额外网络。");
                    ExplicitDefault=true;
                }else throw new IOException("无法核实原进程的全局启动参数。");
            }
            if(i>=args.Length||!Same(Full(profile),config))throw new IOException("control.key 与原启动配置不匹配。");
            Desktop=args[i]=="desktop-host";
            if(!Desktop&&args[i]!="up")throw new IOException("控制端口不属于可接管的节点。");
            Options=args.Skip(i+1).ToArray();
        }
        // A second virtual network (or an attached desktop) may be using
        // the same installation. Never stop one core and only then discover
        // that another process prevents the file switch.
        public static void Exclusive(string dir,Launch node){
            foreach(var file in new[]{"norain3.exe",DesktopExe}){
                string path=Path.Combine(dir,file).Replace("\\","\\\\").Replace("'","\\'");
                using(var query=new ManagementObjectSearcher("SELECT ProcessId FROM Win32_Process WHERE ExecutablePath='"+path+"'"))
                using(var data=query.Get()){
                    foreach(ManagementObject item in data){
                        int id=Convert.ToInt32(item["ProcessId"]);
                        int expected=node==null?0:file==DesktopExe?(node.Desktop?node.AppPid:0):node.Pid;
                        if(id!=expected)throw new IOException("本安装还在运行其他网络或管理窗口。请先正常退出额外实例，未停止任何节点。");
                    }
                }
            }
        }
        public static Launch Find(string dir,string config){
            int pid=Listener(config);
            if(pid==0)return null;
            using(var p=Process.GetProcessById(pid))
            using(var self=Process.GetCurrentProcess()){
                var launch=new Launch{Pid=pid,AppPid=pid,Started=p.StartTime.ToUniversalTime().Ticks,Admin=Elevated(self)};
                if(p.SessionId!=self.SessionId||Elevated(p)!=launch.Admin)
                    throw new IOException("节点与安装器的会话或权限不同，请以原权限升级或先手动退出。");
                string image=p.MainModule.FileName;
                if(!Same(image,launch.Image(dir)) && !Same(Path.GetFileName(image),"norain3.exe"))
                    throw new IOException("control.key 指向其他程序，不会停止它。");
                int parent;
                string[] args=ProcessArgs(pid,out parent);
                launch.Parse(args,ReadProfile(Path.Combine(dir,"norain.profile")),config);
                if(launch.Desktop){
                    using(var frontend=Process.GetProcessById(parent)){
                        if(frontend.SessionId!=self.SessionId||frontend.StartTime>p.StartTime||
                           !Same(frontend.MainModule.FileName,Path.Combine(Path.GetDirectoryName(image),"frontend.exe")))
                            throw new IOException("桌面控制器与核心归属不符。");
                        int app;
                        ProcessArgs(parent,out app);
                        using(var owner=Process.GetProcessById(app)){
                            if(owner.StartTime>frontend.StartTime||owner.SessionId!=self.SessionId||
                                !Same(owner.MainModule.FileName,launch.Image(dir))||Elevated(owner)!=launch.Admin)
                                throw new IOException("请先退出不属于本安装目录的桌面客户端。");
                            int ignore;
                            launch.Login=ProcessArgs(app,out ignore).Contains("-login");
                            launch.Tray=owner.MainWindowHandle==IntPtr.Zero;
                            launch.AppPid=app;
                        }
                    }
                }else if(!Same(image,launch.Image(dir))){
                    throw new IOException("control.key 与本次安装程序不匹配，未停止其他实例。");
                }
                if(p.HasExited||Listener(config)!=pid)throw new IOException("控制实例在检查时发生变化。");
                return launch;
            }
        }
        public void Stop(string tool,string dir,string config){
            using(var process=Process.GetProcessById(Pid))
            using(var app=Process.GetProcessById(AppPid)){
                Launch live=Find(dir,config);
                if(!Matches(live)||Pid!=live.Pid||AppPid!=live.AppPid||Started!=live.Started)
                    throw new IOException("控制实例已变更，未停止它。");
                Cli(tool,config,"upgrade stop -pid "+Pid);
                if(!process.WaitForExit(30000)||!app.WaitForExit(12000))
                    throw new IOException("旧程序仍在退出，请检查托盘窗口和后台进程。未强制结束进程。");
                if(Listener(config)!=0)throw new IOException("检测到其他节点自动启动，已停止切换。");
            }
        }
        public Process Start(string dir,string config){
            using(var self=Process.GetCurrentProcess())
                if(Elevated(self)!=Admin)throw new IOException("请以升级前相同的权限恢复节点。");
            string command="-dir "+Quote(config)+(Desktop?(Login?" -login":""):(ExplicitDefault?" -network default up":" up"));
            foreach(var arg in Options)command+=" "+Quote(arg);
            var info=Command(Image(dir),command);
            if(Desktop)info.EnvironmentVariables["NORAIN_UPGRADE_RESTORE"]=Tray?"tray":"1";
            return Process.Start(info);
        }
        public Health Verify(Process started,string tool,string dir,string config,Health baseline){
            var watch=Stopwatch.StartNew();
            while(watch.ElapsedMilliseconds<30000){
                if(started.WaitForExit(180))throw new IOException("启动失败，节点已退出，退出码 "+started.ExitCode);
                if(Listener(config)==0)continue;
                Launch live=Find(dir,config);
                if(!Matches(live)||live.AppPid!=started.Id)throw new IOException("实例参数或进程归属不符，未接管其他实例。");
                return VerifyStable(started,tool,config,live.Pid,baseline);
            }
            throw new IOException("等待本地节点启动超时。");
        }
        // The verified CLI waits for two consecutive heartbeats with the same
        // endpoint and identity. Verify the process still owns the listener
        // afterwards, without reading status.json a third time from Windows.
        internal static Health VerifyStable(Process app,string tool,string config,int pid,Health baseline){
            var h=Inspect(tool,config,"health -timeout 20s -pid "+pid+baseline.RestorePolicy(tool)+" -install");
            baseline.Match(h);
            bool revoked=baseline.provider_active&&!h.provider_active&&h.roster_version>baseline.roster_version;
            if(app.WaitForExit(200)||Listener(config)!=pid||h.pid!=pid||h.jobs<baseline.jobs||
               h.system!=baseline.system||!revoked&&h.provider_active!=baseline.provider_active)
                throw new IOException("节点进程、传输任务或配置状态异常。");
            return h;
        }
    }
}
