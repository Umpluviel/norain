using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Threading;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace Norain {
    public sealed class Peer {
        public string Route,DirectText,RelayText;
        public string Name, IP, Path, Reason, Diagnostic, LastICE;
        public string[] STUN;
        public long DirectBytes, RelayBytes;
        public bool Control;
        // Older cores send only Control. Keep that information usable on its own.
        public string ControlState, ControlError, NextControlRetry;
        public string ProgramVersion, Negotiation, ControlSource;
        public int ProtocolVersion;
        public string[] Capabilities;
        public string ControlText {
            get {
                if(ControlState=="expired")return "证书过期";
                if(Negotiation=="incompatible")return "版本不兼容";
                if(Control)return "已连接";
                switch(ControlState){
                    case "dialing":return "连接中";
                    case "backoff":return "等待重试";
                    case "manual":return "手动重试";
                    case "blocked":return "已阻止";
                    case "waiting":return "等待引导";
                    case "pending":return "等待连接";
                    default:return "未连接";
                }
            }
        }
        public string ControlDetail {
            get {
                string text="控制通道  "+ControlText;
                switch(ControlSource){
                    case "registered":text+="    ·    登记地址";break;
                    case "cached":text+="    ·    已验证的本地缓存";break;
                    case "discovered":text+="    ·    临时发现的地址";break;
                    case "inbound":text+="    ·    对端主动连接";break;
                }
                if(Negotiation=="incompatible")return text+"\n双方没有可用的共同协议。请检查版本及签名成员表。";
                if(Control&&ControlState!="expired"){
                    if(Negotiation=="legacy")text+="    ·    对端未声明扩展能力，仅使用基础功能";
                    if(Negotiation=="negotiated")text+="    ·    协议 "+ProtocolVersion;
                    return text;
                }
                if(ControlState=="waiting")return text+"\n等待引导节点提供可用地址，仍可接受已授权成员的入站连接。";
                DateTimeOffset next;
                if(ControlState=="backoff"&&DateTimeOffset.TryParse(NextControlRetry,CultureInfo.InvariantCulture,DateTimeStyles.None,out next))
                    text+="    ·    下次尝试  "+next.ToLocalTime().ToString("HH:mm:ss");
                if(!string.IsNullOrWhiteSpace(ControlError))text+="\n最近失败  "+ControlError;
                return text;
            }
        }
        public string ProtocolDetail {
            get {
                if(string.IsNullOrEmpty(Negotiation))
                    return Control?"本机核心未提供协议协商信息。":"控制通道尚未建立，暂时无法核对协议。";
                if(Negotiation=="pending")return "正在协商双方可用的功能。";
                if(Negotiation=="incompatible")return "未协商出兼容版本，已暂停建立控制通道。";
                if(Negotiation=="legacy")return "基础协议  "+ProtocolVersion+"    ·    对端版本未知，未启用扩展功能。";
                if(Negotiation!="negotiated")return "暂时无法识别对端协商状态。";
                var version=string.IsNullOrWhiteSpace(ProgramVersion)?"未声明":ProgramVersion;
                var discover=Capabilities!=null&&Capabilities.Contains("control-endpoint-v1");
                return "对端版本  "+version+"    ·    网络协议  "+ProtocolVersion+
                    "\n临时地址发现  "+(discover?"双方均支持":"双方尚未协商启用");
            }
        }
    }
    public sealed class ExitNode {
        public long LatencyMS,KiBps,Reachable;
        public string Name, Device, ID, State, Address;
        public string Caption;
        public override string ToString() {return Caption;}
    }
    public sealed class Entry { public string Name, SHA256; public long Size; }
    public sealed class Job {
        public string ID, State, Error, Device, Direction, Folder;
        public long Done, Total, Speed;
        public string Caption, DirectionText, StatusText, ProgressText, SpeedText;
        public int Percent;
        public bool Active,CanAccept;
        public Entry[] Files;
    }
    public sealed class PublicConfig {
        public string Host="", Bind="", Cert="", Key="";
        public int Port, HTTPS;
    }
    public sealed class Snapshot {
        public bool Shared;
        public TLSStatus TLS;
        public bool AutomaticExit, StartupSupported, HasProxyPolicy, LegacyProxy, AutoProxy, ProxyPending, RequestTunnel, AutoProvider, RegisteredProvider;
        public string StartupStatus;
        public string SelectedExit,SelectionReason,PhysicalInterface,BypassError,ProxyPreferenceError;
        public string Badge, Summary, TunName;
        public string Device, IP, Owner, Mode, Rules, ProxyStats, ExitName, ExitInterface;
        public int Version, Port;
        public bool System, SystemProxyPaused, WholeNetwork;
        public Peer[] Peers;
        public Job[] Jobs;
        public string[] Interfaces, Allow, Labels;
        public ExitNode[] Exits;
        public PublicConfig Public;
        public void Normalize(){
            Peers=Peers??new Peer[0]; Jobs=Jobs??new Job[0]; Exits=Exits??new ExitNode[0];
            Interfaces=Interfaces??new string[0]; Allow=Allow??new string[0]; Labels=Labels??new string[0];
        }
    }
    public sealed class Reply {
        public TLSStatus TLS;
        public string Message,Error;
        public bool Ended,CleanShutdown,DesktopReconnect;
        public int DesktopAPI;
        public string CoreVersion;
        public string[] Pages,Modes;
        public Snapshot State;
    }
    public sealed partial class Host : IDisposable {
        readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength=64*1024*1024 };
        readonly SemaphoreSlim pipe=new SemaphoreSlim(1,1);
        readonly string[] options;
        Process child;
        volatile bool disposed;
        public readonly string Folder;
        public readonly bool Attach,SkipAutoTun;
        int resumedPID;
        internal bool Resumed {get{return resumedPID>0;}}
        internal void StopResumed(){
            if(Resumed&&!Ended){
                Task.Run(()=>RunEmbeddedCLI(new[]{"-dir",Folder,"upgrade","stop","-pid",resumedPID.ToString()})).GetAwaiter().GetResult();
            }
        }
        public bool Ended,CleanShutdown;
        public Host(string[] args) {
            var opts=new List<string>();
            for(int i=0;i<args.Length;i++){
                if(args[i]=="-dir"){
                    if(++i==args.Length||string.IsNullOrWhiteSpace(args[i]))throw new ArgumentException("请在 -dir 后指定配置目录。");
                    Folder=Path.GetFullPath(args[i]);
                }
                else if(args[i]=="-skip-auto-tun")SkipAutoTun=true;
                else if(args[i]=="-attach") Attach=true;
                else if(args[i]!="-login") opts.Add(args[i]);
            }
            if(Folder==null)Folder=DefaultFolder(AppDomain.CurrentDomain.BaseDirectory);
            IdentifyNetwork();
            options=opts.ToArray();
        }
        internal static string DefaultFolder(string dir){
            string marker=Path.Combine(dir,"norain.profile");
            // File.Exists hides access errors. Only an absent marker means portable mode.
            try{File.GetAttributes(marker);}
            catch(FileNotFoundException){return Path.Combine(dir,".norain");}
            string path=new UTF8Encoding(false,true).GetString(File.ReadAllBytes(marker)).TrimStart('\uFEFF').Trim().Replace('/','\\');
            bool drive=path.Length>=3&&path[1]==':'&&path[2]=='\\'&&char.IsLetter(path[0]);
            bool unc=path.StartsWith(@"\\")&&path.Length>2&&path[2]!='\\'&&path.IndexOf('\\',3)>=3;
            if((!drive&&!unc)||path.IndexOfAny(new[]{'\r','\n','\0'})>=0)
                throw new InvalidDataException("norain.profile 应只包含一行完整的配置目录路径。请修复文件或用 -dir 指定原目录。");
            return Path.GetFullPath(path);
        }
        internal static string Arg(string s) {
            var b=new StringBuilder("\""); int n=0;
            foreach(char c in s) {
                if(c=='\\'){ n++; continue; }
                b.Append('\\',c=='"'?2*n+1:n); b.Append(c); n=0;
            }
            return b.Append('\\',2*n).Append('"').ToString();
        }
        static string Digest(string file){
            using(var f=File.OpenRead(file))using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(f)).Replace("-","");
        }
        // Extract only the three embedded, hash-pinned runtime components.
        // A new build gets an independent cache so running versions coexist.
        internal static string Install(){
            var asm=Assembly.GetExecutingAssembly();
            string[] names={"frontend.exe","norain3.exe","wintun.dll"};
            var resources=asm.GetManifestResourceNames();
            var hashes=names.Select(n=>resources.Single(x=>x.StartsWith(n+".")).Substring(n.Length+1)).ToArray();
            string folder=Path.Combine(
#if UITEST
                AppDomain.CurrentDomain.BaseDirectory,
#else
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
#endif
                "Norain","runtime",
                string.Join("-",hashes.Select(x=>x.Substring(0,16))));
            Directory.CreateDirectory(folder);
            for(int i=0;i<names.Length;i++){
                string file=Path.Combine(folder,names[i]);
                if(File.Exists(file)&&Digest(file)==hashes[i])continue;
                string tmp=Path.Combine(folder,Guid.NewGuid().ToString("N")+".part");
                try{
                    using(var src=asm.GetManifestResourceStream(names[i]+"."+hashes[i]))
                    using(var unzip=new GZipStream(src,CompressionMode.Decompress))
                    using(var dst=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None))unzip.CopyTo(dst);
                    if(Digest(tmp)!=hashes[i])throw new Exception("运行组件校验失败");
                    if(File.Exists(file)) {
                        if(Digest(file)!=hashes[i])File.Replace(tmp,file,null);
                    } else {
                        try{File.Move(tmp,file);}catch(IOException){if(!File.Exists(file)||Digest(file)!=hashes[i])throw;}
                    }
                }finally{if(File.Exists(tmp))File.Delete(tmp);}
            }
            return Path.Combine(folder,names[0]);
        }
        async Task<Reply> Read(){
            var line=await child.StandardOutput.ReadLineAsync();
            if(line==null){Ended=true;throw new Exception("桌面控制器已停止");}
            var r=json.Deserialize<Reply>(line);
            if(r.Ended){Ended=true;CleanShutdown=r.CleanShutdown;}
            if(!string.IsNullOrEmpty(r.Error))throw new Exception(r.Error);
            return r;
        }
        public async Task<Reply> Start(){
            string exe=await Task.Run((Func<string>)Install);
            networkCLI=Path.Combine(Path.GetDirectoryName(exe),"norain3.exe");
            if(disposed)throw new ObjectDisposedException("Norain");
            if(!Attach&&!Program.Recovering&&File.Exists(Path.Combine(Folder,"control.key"))){
                var previous=await RunEmbeddedCLI(new[]{"-dir",Folder,"desktop-resume"});
                if(!int.TryParse(previous.Trim(),out resumedPID)||resumedPID<0)throw new IOException("无法核对静默节点。");
            }
            if(disposed)throw new ObjectDisposedException("Norain");
            var args=Resumed?new[]{Folder,"resume",resumedPID.ToString()}.Select(Arg):
                new[]{Folder,Attach?"attach":"start"}.Concat(options).Select(Arg);
            var start=new ProcessStartInfo(exe,string.Join(" ",args)){
                CreateNoWindow=true,UseShellExecute=false,RedirectStandardInput=true,RedirectStandardOutput=true,
                StandardOutputEncoding=new UTF8Encoding(false),WindowStyle=ProcessWindowStyle.Hidden
            };
            start.EnvironmentVariables.Remove("NODE_OPTIONS");
            start.EnvironmentVariables["NORAIN_DESKTOP"]=Application.ExecutablePath;
            child=Process.Start(start);
            return await Read();
        }
        public async Task<Reply> Request(object q){
            await pipe.WaitAsync();
            try{
                if(child==null || disposed)throw new Exception("桌面控制器正在启动");
                if(child.HasExited){Ended=true;throw new Exception("桌面控制器已停止");}
                var buf=Encoding.UTF8.GetBytes(json.Serialize(q)+"\n");
                await child.StandardInput.BaseStream.WriteAsync(buf,0,buf.Length);
                await child.StandardInput.BaseStream.FlushAsync();
                return await Read();
            }finally{pipe.Release();}
        }
        public void Dispose(){
            disposed=true;
            if(child==null)return;
            if(!child.HasExited){
                child.StandardInput.Close();
                if(!child.WaitForExit(18000)&&!Program.Recovering)MessageBox.Show("节点仍在释放系统路由，请稍后检查 norain3 status。","Norain");
            }
            child.Dispose();
        }
    }
}
