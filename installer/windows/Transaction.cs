using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Web.Script.Serialization;
using Microsoft.Win32;

sealed partial class Setup {
    // The journal is a write-ahead log: each mutation has its old value,
    // intended new value and a durable recovery record before it takes place.
    // Never store keys, control tokens or credentials in this log.
    public sealed class FileChange {
        public string Name {get;set;}
        public string OldHash {get;set;}
        public string NewHash {get;set;}
    }
    public sealed class Setting {
        public string Key {get;set;}
        public string Name {get;set;}
        public string Before {get;set;}
        public string After {get;set;}
        public RegistryValueKind Kind {get;set;}
        public RegistryValueKind NewKind {get;set;}
        public void Restore(){
            using(var k=Registry.CurrentUser.OpenSubKey(Key,true)){
                if(k==null&&Before==null)return;
                if(k==null)throw new IOException("原注册表项已被外部删除。");
                var current=k.GetValue(Name,null,RegistryValueOptions.DoNotExpandEnvironmentNames);
                var kind=current==null?RegistryValueKind.None:k.GetValueKind(Name);
                if(object.Equals(current,Before)&&kind==Kind)return;
                if(!object.Equals(current,After)||After!=null&&kind!=NewKind)
                    throw new IOException("保留已被外部修改的注册表值 "+Key+"\\"+Name);
                if(Before==null)k.DeleteValue(Name,false);else k.SetValue(Name,Before,Kind);
                k.Flush();
            }
        }
    }
    public sealed class UndoLog:Stack<Action> {
        public Transaction Tx;
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool MoveFileEx(string from,string to,int flags);
    static void MoveSynced(string from,string to,bool replace=false){
        if(!MoveFileEx(from,to,8|(replace?1:0)))
            throw new IOException("无法切换文件 "+Path.GetFileName(to),new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
    }
    static void PrivateFolder(string path){
        var acl=new DirectorySecurity();
        acl.SetAccessRuleProtection(true,false);
        using(var who=WindowsIdentity.GetCurrent()){
            acl.AddAccessRule(new FileSystemAccessRule(who.User,FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit,PropagationFlags.None,AccessControlType.Allow));
        }
        Directory.CreateDirectory(path,acl);
    }
    static void Plain(string name){
        if((File.GetAttributes(name)&FileAttributes.ReparsePoint)!=0)
            throw new IOException("拒绝在升级过程中跟随链接 "+name);
    }
    static string Hash(Stream stream){
        using(var sha=SHA256.Create())return BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","");
    }
    static string Digest(string file){
        Plain(file);
        using(var stream=File.OpenRead(file))return Hash(stream);
    }
    internal static void CheckRoom(string dir,long bytes){
        long available=new DriveInfo(Path.GetPathRoot(dir)).AvailableFreeSpace;
        if(available<bytes)throw new IOException("可用磁盘空间不足，已取消切换。需要至少 "+((bytes+1048575)/1048576)+" MB。");
    }
    static long StateSize(string config){
        long total=ProfileSize(config);
        string networks=Path.Combine(config,"networks");
        if(Directory.Exists(networks)){
            Plain(networks);
            foreach(var child in Directory.EnumerateDirectories(networks)){
                Plain(child);
                total=checked(total+ProfileSize(child));
            }
        }
        return total;
    }
    static long ProfileSize(string config){
        long total=0;
        foreach(string name in new[]{"device.key","provider.key","network.nri","membership.guard","transfers.json","proxy-settings.json",
                                      "tun-name.txt","enhanced-rules.txt","desktop-reconnect","desktop-tray-exit","provider-paused","manual-proxy-lease.json",
                                      "dns-lease.json","routes-recovery.json","networks.json","shared-adapter-slots.json"}){
            var file=new FileInfo(Path.Combine(config,name));
            if(file.Exists)total=checked(total+file.Length);
        }
        return total;
    }
    public sealed class Transaction {
        public string Dir {get;set;}
        public string Config {get;set;}
        public string Stage {get;set;}
        public string Phase {get;set;}
        public string ToolHash {get;set;}
        public string OriginalImageHash {get;set;}
        public Launch Node {get;set;}
        public Health Before {get;set;}
        public int NewPID {get;set;}
        public long NewStarted {get;set;}
        public long BeganUtc {get;set;}
        public List<FileChange> Files {get;set;}
        public List<Setting> Settings {get;set;}
        public List<FileChange> Links {get;set;}
        public List<string> Folders {get;set;}
        public Transaction(){
            Files=new List<FileChange>();Settings=new List<Setting>();
            Links=new List<FileChange>();Folders=new List<string>();
            BeganUtc=DateTime.UtcNow.Ticks;
        }
        // Diagnostics are best effort and strictly outside the commit decision.
        // Never overwrite any existing report, even one from another application.
        public bool Record(string result){
            try{
                if(!File.Exists(Path.Combine(Dir,"norain.profile")))return false;
                var now=DateTime.UtcNow;
                var entry=new {
                    installer="3.3.1",finished_utc=now.ToString("o"),
                    elapsed_ms=Math.Max(0,(now.Ticks-BeganUtc)/TimeSpan.TicksPerMillisecond),
                    running_before=Node!=null,desktop=Node!=null&&Node.Desktop,
                    peers_before=Before==null?0:Before.peers_online,
                    exit_ready_before=Before!=null&&Before.exit_ready,verification=result
                };
                var bytes=Utf8.GetBytes(new JavaScriptSerializer().Serialize(entry));
                string path=Path.Combine(Dir,"norain-upgrade-"+now.ToString("yyyyMMdd-HHmmss")+"-"+Guid.NewGuid().ToString("N")+".json");
                using(var f=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                    f.Write(bytes,0,bytes.Length);f.Flush(true);
                }
                return true;
            }catch(Exception){return false;}
        }
        static byte[] Entropy(string stage){return Utf8.GetBytes("Norain3.Windows.Transaction.1\n"+stage.ToUpperInvariant());}
        public void Save(string phase){
            var file=Path.Combine(Stage,"journal.dat");
            var tmp=file+".tmp";
            var previous=Phase;
            Phase=phase;
            try{
                var next=new JavaScriptSerializer().Serialize(this);
                var data=ProtectedData.Protect(Utf8.GetBytes(next),Entropy(Stage),DataProtectionScope.CurrentUser);
                if(File.Exists(tmp))File.Delete(tmp);
                using(var f=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
                    f.Write(data,0,data.Length);f.Flush(true);
                }
                MoveSynced(tmp,file,true);
            }catch{Phase=previous;throw;}
        }
        public static Transaction Read(string dir,string config,string stage){
            Plain(stage);
            string file=Path.Combine(stage,"journal.dat");
            if(!File.Exists(file))throw new IOException("缺少可验证的事务记录，保留恢复目录 "+stage);
            Plain(file);
            var body=ProtectedData.Unprotect(File.ReadAllBytes(file),Entropy(stage),DataProtectionScope.CurrentUser);
            var tx=new JavaScriptSerializer().Deserialize<Transaction>(Utf8.GetString(body));
            if(tx==null||!Same(dir,tx.Dir)||!Same(stage,tx.Stage)||!Same(config,tx.Config))
                throw new IOException("恢复目录与本次安装或设备路径不一致。");
            return tx;
        }
        public string Tool(){
            var tool=Path.Combine(Stage,"probe.exe");
            if(!Same(Digest(tool),ToolHash))throw new IOException("恢复工具校验失败，保留恢复目录。");
            return tool;
        }
        public void SaveSetting(string key,string name,string before,string after,RegistryValueKind kind,RegistryValueKind newKind){
            Settings.Add(new Setting{Key=key,Name=name,Before=before,After=after,Kind=kind,NewKind=newKind});
            Save(Phase);
        }
        public void Switch(List<string> names,Action<Stack<Action>> configure,UndoLog undo){
            var guards=new List<FileStream>();
            try{
                foreach(string name in names){
                    string target=Path.Combine(Dir,name);
                    string folder=Path.GetDirectoryName(target);
                    if(!Same(folder,Dir)){
                        if(!Same(folder,Path.Combine(Dir,"docs")))throw new IOException("安装包子目录异常。");
                        if(!Directory.Exists(folder)&&!Folders.Contains(folder))Folders.Add(folder);
                        if(Directory.Exists(folder))Plain(folder);
                    }
                    string previous=null;
                    if(File.Exists(target)){
                        Plain(target);
                        if(name.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)||name.EndsWith(".dll",StringComparison.OrdinalIgnoreCase)){
                            var guard=GuardBinary(target);guards.Add(guard);previous=Hash(guard);
                        }else previous=Digest(target);
                    }
                    Files.Add(new FileChange{Name=name,OldHash=previous,NewHash=Digest(Path.Combine(Stage,"new",name))});
                }
                if(Node!=null&&Files.Single(f=>Same(f.Name,Node.Desktop?DesktopExe:"norain3.exe")).OldHash!=OriginalImageHash)
                    throw new IOException("原程序在交接期间已经改变。");
                Save("switch");
                foreach(string folder in Folders)Directory.CreateDirectory(folder);
                foreach(var f in Files){
                    var target=Path.Combine(Dir,f.Name);
                    if(f.OldHash!=null){
                        string backup=Path.Combine(Stage,"previous",f.Name);
                        Directory.CreateDirectory(Path.GetDirectoryName(backup));
                        MoveSynced(target,backup);
                    }
                    MoveSynced(Path.Combine(Stage,"new",f.Name),target);
                    if(Digest(target)!=f.NewHash)throw new IOException("程序文件切换校验失败 "+f.Name);
                }
                CheckProfile(ReadProfile(Path.Combine(Dir,"norain.profile")),Config);
                Before.Match(Inspect(Path.Combine(Dir,"norain3.exe"),Config,"check -allow-empty"));
                configure(undo);
            }finally{foreach(var f in guards)f.Dispose();}
        }
        void RestoreFile(FileChange f){
            string target=Path.Combine(Dir,f.Name),backup=Path.Combine(Stage,"previous",f.Name);
            if(Directory.Exists(Path.GetDirectoryName(target)))Plain(Path.GetDirectoryName(target));
            bool exists=File.Exists(target),saved=File.Exists(backup);
            if(!saved&&f.OldHash!=null){
                if(!exists||Digest(target)!=f.OldHash)throw new IOException("所需恢复文件缺失 "+f.Name);
                return;
            }
            if(saved&&(f.OldHash==null||Digest(backup)!=f.OldHash))throw new IOException("备份文件校验失败 "+f.Name);
            if(exists&&Digest(target)!=f.NewHash)throw new IOException("保留外部变更的文件 "+f.Name);
            if(saved)MoveSynced(backup,target,exists);
            else if(exists)File.Delete(target);
        }
        void Undo(UndoLog undo){
            var problems=new List<string>();
            Action<Action> restore=action=>{try{action();}catch(Exception ex){problems.Add(ex.Message);}};
            while(undo.Count>0)restore(undo.Pop());
            foreach(var s in Settings.AsEnumerable().Reverse())restore(s.Restore);
            foreach(var link in Links)restore(()=>{
                if(!File.Exists(link.Name))return;
                if(Digest(link.Name)!=link.NewHash)throw new IOException("保留其他应用修改的快捷方式。");
                File.Delete(link.Name);
            });
            foreach(var file in Files.AsEnumerable().Reverse())restore(()=>RestoreFile(file));
            foreach(string folder in Folders.AsEnumerable().Reverse())restore(()=>{
                if(Directory.Exists(folder)&&!Directory.EnumerateFileSystemEntries(folder).Any())Directory.Delete(folder);
            });
            if(problems.Count!=0)throw new IOException(string.Join("\n",problems));
        }
        public void Restore(UndoLog undo){
            if(Phase=="prepare"||Phase=="complete")return;
            if(Node!=null){
                var current=Launch.Find(Dir,Config);
                if(current!=null){
                    if(!Node.Matches(current))throw new IOException("检测到其他运行实例，保留恢复目录。");
                    if((Phase=="stop"&&current.Pid==Node.Pid&&current.Started==Node.Started||Phase=="restored")&&
                       Digest(Node.Image(Dir))==OriginalImageHash){
                        using(var app=Process.GetProcessById(current.AppPid))
                            Launch.VerifyStable(app,Tool(),Config,current.Pid,Before);
                        return;
                    }
                    if(Phase!="launch"||current.AppPid!=NewPID||current.Started<NewStarted)
                        throw new IOException("程序切换过程中发现未知实例，请先正常退出该实例。");
                    current.Stop(Tool(),Dir,Config);
                }
            }
            if(Phase!="restored"){
                using(var core=OwnCore(Config))
                using(var writer=OwnFile(Path.Combine(Config,"write.lock"),Stage)){
                    if(Listener(Config)!=0)throw new IOException("恢复时控制端口仍被占用。");
                    // Drop only candidate state bound to the sealed legacy policy.
                    // Keep both profile locks until cleanup and file rollback finish.
                    if(Phase=="launch"&&Node!=null&&Before!=null&&!String.IsNullOrEmpty(Before.policy_sha256)){
                        var tool=Tool();
                        Cli(tool,Config,"upgrade cleanup"+Before.RestorePolicy(tool));
                    }
                    if(Phase!="stop")Undo(undo);
                    Save("restored");
                }
            }
            if(Node!=null){
                if(Digest(Node.Image(Dir))!=OriginalImageHash)throw new IOException("不执行校验失败的原程序。");
                // The installer never rolls back signed membership or grants.
                // Reject a stale roster even when relaunching a legacy executable.
                var tool=Tool();
                Before.Match(Inspect(tool,Config,"check -offline"));
                using(var p=Node.Start(Dir,Config))Node.Verify(p,tool,Dir,Config,Before);
            }
        }
    }
    static void Recover(string dir,string config,Action<int,string> update){
        var stages=Directory.GetDirectories(dir,".stage-*");
        if(stages.Length==0)return;
        if(stages.Length!=1)throw new IOException("发现多个恢复目录，无法确认升级顺序，请核对安装路径。");
        var stage=stages[0];
        update(3,"发现中断的安装，正在核实事务与原程序");
        try{
            var tx=Transaction.Read(dir,config,stage);
            string phase=tx.Phase;
            // A cut can occur before Switch or between saving restored and
            // releasing the writer. Those phases skip the normal rollback lock.
            string writer=Path.Combine(config,"write.lock");
            if((phase=="prepare"||phase=="restored"||phase=="complete")&&File.Exists(writer)){
                using(var core=OwnCore(config))
                using(var held=OwnFile(writer,stage)){}
            }
            tx.Restore(new UndoLog{Tx=tx});
            tx.Save("complete");
            if(phase!="complete"&&phase!="prepare")tx.Record("recovered_after_interruption");
            Directory.Delete(stage,true);
        }catch(Exception ex){
            throw new IOException("自动恢复未完成，保留恢复目录 "+stage+"\n"+ex.Message,ex);
        }
        throw new IOException("已恢复上次中断的安装事务。请核对原节点后重新运行安装器。");
    }
}
