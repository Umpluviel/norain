using System;
using System.Collections.Generic;
using System.Diagnostics;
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
        public bool AutomaticExit;
        public string SelectedExit,SelectionReason,PhysicalInterface,BypassError;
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
        public string Message,Error;
        public bool Ended;
        public string[] Pages,Modes;
        public Snapshot State;
    }
    public sealed class Host : IDisposable {
        readonly JavaScriptSerializer json = new JavaScriptSerializer { MaxJsonLength=64*1024*1024 };
        readonly SemaphoreSlim pipe=new SemaphoreSlim(1,1);
        readonly string[] options;
        Process child;
        volatile bool disposed;
        public readonly string Folder;
        public readonly bool Attach;
        public bool Ended;
        public Host(string[] args) {
            Folder=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,".norain");
            var profile=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"norain.profile");
            if(File.Exists(profile)){
                var selected=File.ReadAllText(profile).Trim();
                if(Path.IsPathRooted(selected))Folder=Path.GetFullPath(selected);
            }
            var opts=new List<string>();
            for(int i=0;i<args.Length;i++){
                if(args[i]=="-dir" && i+1<args.Length) Folder=Path.GetFullPath(args[++i]);
                else if(args[i]=="-attach") Attach=true;
                else if(args[i]!="-login") opts.Add(args[i]);
            }
            options=opts.ToArray();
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
        static string Install(){
            var asm=Assembly.GetExecutingAssembly();
            string[] names={"frontend.exe","norain3.exe","wintun.dll"};
            var resources=asm.GetManifestResourceNames();
            var hashes=names.Select(n=>resources.Single(x=>x.StartsWith(n+".")).Substring(n.Length+1)).ToArray();
            string folder=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Norain","runtime",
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
            if(r.Ended)Ended=true;
            if(!string.IsNullOrEmpty(r.Error))throw new Exception(r.Error);
            return r;
        }
        public async Task<Reply> Start(){
            string exe=await Task.Run((Func<string>)Install);
            if(disposed)throw new ObjectDisposedException("Norain");
            var args=new[]{Folder,Attach?"attach":"start"}.Concat(options).Select(Arg);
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
                if(!child.WaitForExit(18000))MessageBox.Show("节点仍在释放系统路由，请稍后检查 norain3 status。","Norain");
            }
            child.Dispose();
        }
    }
}
