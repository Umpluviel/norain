// Compiled separately by test.ps1. No form, registry, services or system shortcuts.
using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;

static class SetupTests {
    [System.Runtime.InteropServices.DllImport("kernel32.dll",CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
    static extern bool CreateHardLink(string link,string existing,IntPtr reserved);
    static void Require(bool condition,string message){
        if(!condition)throw new Exception(message);
    }
    static void Reject(Action action,string reason){
        try{action();}
        catch(Exception ex){
            Require(ex.ToString().Contains(reason),"Unexpected failure: "+ex);
            return;
        }
        throw new Exception("Expected rejection: "+reason);
    }
    static void TestInterruptedLock(string root){
        string owner=Path.Combine(root,".stage-one"),path=Path.Combine(root,"write.lock");
        Action take=()=>{using(Setup.OwnFile(path,owner)){}};
        // Publish a file exactly as setup does, then close without scheduling
        // deletion to simulate the lock left on disk after a power failure.
        using(Setup.PublishLock(path,owner)){
            Reject(take,"无法独占");
        }
        var saved=File.ReadAllBytes(path);
        Require(saved.Length>0,"empty owner proof");
        Reject(()=>{using(Setup.OwnFile(path,owner+"-other")){}},"无法独占");
        string alias=path+".alias";
        Require(CreateHardLink(alias,path,IntPtr.Zero),"hard link fixture");
        Reject(take,"无法独占");
        Require(saved.SequenceEqual(File.ReadAllBytes(alias)),"hard link changed");
        File.Delete(alias);
        File.Move(path,alias);
        Reject(()=>{using(Setup.OwnFile(alias,owner)){}},"无法独占");
        File.Copy(alias,path);
        Reject(take,"无法独占");
        Require(saved.SequenceEqual(File.ReadAllBytes(path)),"copied lock changed");
        File.Delete(path);
        File.Move(alias,path);
        using(Setup.OwnFile(path,owner)){
            Reject(take,"无法独占");
        }
        Require(!File.Exists(path),"reclaimed lock not released");
        using(Setup.PublishLock(path,owner)){}
        var modified=File.ReadAllBytes(path);
        modified[modified.Length-1]^=1;
        File.WriteAllBytes(path,modified);
        Reject(take,"无法独占");
        Require(modified.SequenceEqual(File.ReadAllBytes(path)),"damaged proof changed");
        File.WriteAllBytes(path,new byte[0]);
        Reject(take,"无法独占");
        Require(File.Exists(path)&&new FileInfo(path).Length==0,"foreign empty lock deleted");
        File.Delete(path);
        Require(!Directory.EnumerateFiles(root,".norain-lock-*.tmp").Any(),"temporary lock left over");
        Console.WriteLine("PASS sealed lock recovery, busy, foreign, damaged, moved, copied and hard-linked locks");
    }
    [STAThread] static int Main(string[] args){
        if(args.Length>1){
            var stage=AppDomain.CurrentDomain.BaseDirectory;
            var profile=Path.Combine(stage,"cleanup test");
            if(args.Length==8&&args[0]=="-dir"&&args[1]==profile&&args[2]=="upgrade"&&args[3]=="cleanup"&&
               args[4]=="-restore-policy"&&args[5]==Path.Combine(stage,"proxy-policy.json")&&
               args[6]=="-policy-sha256"&&args[7].Length==64&&File.Exists(Path.Combine(profile,"write.lock"))){
                using(var core=File.Open(Path.Combine(profile,"core.lock"),FileMode.Open,FileAccess.ReadWrite,FileShare.ReadWrite)){
                    try{core.Lock(0,1);}
                    catch(IOException){Console.Error.WriteLine("expected cleanup failure");}
                }
            }
            return 1;
        }
        try{Run(args);return 0;}
        catch(Exception ex){Console.Error.WriteLine(ex);return 1;}
    }
    static void Run(string[] args){
        string root=args[0],dir=Path.Combine(root,"程序 folder"),config=Path.Combine(root,"配置 folder");
        TestInterruptedLock(root);
        string marker=Path.Combine(dir,"norain.profile"),desktop=Path.Combine(dir,"Norain-Desktop.exe");
        string cli=Path.Combine(dir,"norain3.exe"),doc=Path.Combine(dir,"docs","guide.txt");
        string writer=Path.Combine(config,"write.lock"),key=Path.Combine(config,"device.key");
        Action<Stack<Action>> noop=undo=>{};
        Action install=()=>Setup.Extract(dir,config,(n,s)=>{},noop);
        var launch=new Setup.Launch();
        foreach(var flags in new[]{
            new[]{"-network","default","--dir="+config,"up","-loopback"},
            new[]{"--dir",config,"--network=default","up","-loopback"},
            new[]{"-network=default","--","up","-loopback"}
        }){
            launch.Parse(flags,config,config);
            Require(launch.ExplicitDefault&&!launch.Desktop&&launch.Options.SequenceEqual(new[]{"-loopback"}),"primary network option parsing");
        }
        launch.Parse(new[]{"up","-loopback"},config,config);
        Require(!launch.ExplicitDefault,"legacy launch acquired unsupported flag");
        Reject(()=>launch.Parse(new[]{"-dir",".","up"},config,config),"相对配置路径");
        Reject(()=>launch.Parse(new[]{"--dir=C:device","up"},config,config),"相对配置路径");
        Reject(()=>launch.Parse(new[]{"-network","extra","-dir",config,"up"},config,config),"主网络");
        Reject(()=>launch.Parse(new[]{"-dir",config,"--network=extra","up"},config,config),"主网络");
        Reject(()=>launch.Parse(new[]{"--network=extra","-network","default","up"},config,config),"主网络");
        Reject(()=>launch.Parse(new[]{"-dir",config,"-dir",config,"up"},config,config),"多个设备目录");
        Reject(()=>launch.Parse(new[]{"-dir",config+"-other","up"},config,config),"不匹配");
        string occupied=Path.Combine(root,"temporary.bin");
        File.WriteAllText(occupied,"held");
        using(var reader=File.OpenRead(occupied)){
            var release=System.Threading.Tasks.Task.Run(()=>{System.Threading.Thread.Sleep(200);reader.Close();});
            using(var guard=Setup.GuardBinary(occupied))
                Require(guard.Length==4,"transient read lock was not released");
            release.Wait();
        }
        Reject(()=>Setup.CheckRoom(root,Int64.MaxValue/2),"磁盘空间不足");
        // Interrupted journals are sealed to their staging path and account.
        // Recovery must never replay modified or relocated instructions.
        var scratch=Directory.CreateDirectory(Path.Combine(root,"journal-test")).FullName;
        var previous=new Setup.Transaction{Dir=dir,Config=config,Stage=scratch};
        previous.Save("prepare");
        string tool=Path.Combine(scratch,"probe.exe");
        string policy=Path.Combine(scratch,"proxy-policy.json");
        Require(Setup.Health.SavePolicy(tool)==" -save-policy \""+policy+"\"","policy path must be quoted");
        previous.Before=new Setup.Health();
        Require(previous.Before.RestorePolicy(tool)=="","inactive policy must not be restored");
        File.WriteAllText(policy,"{\"test\":\"private-test-rule\"}");
        Reject(()=>Setup.Health.SavePolicy(tool),"拒绝覆盖");
        using(var sha=System.Security.Cryptography.SHA256.Create())
            previous.Before.policy_sha256=BitConverter.ToString(sha.ComputeHash(File.ReadAllBytes(policy))).Replace("-","").ToLowerInvariant();
        previous.Save("switch");
        var recovered=Setup.Transaction.Read(dir,config,scratch);
        Require(recovered.Phase=="switch","journal phase");
        Require(recovered.Before.RestorePolicy(tool)==" -restore-policy \""+policy+"\" -policy-sha256 "+previous.Before.policy_sha256,
            "policy digest must survive journal recovery");
        recovered.Dir=scratch;
        File.WriteAllText(Path.Combine(scratch,"norain.profile"),config);
        Require(recovered.Record("ready"),"missing test report");
        string report=File.ReadAllText(Directory.GetFiles(scratch,"norain-upgrade-*.json").Single());
        Require(!report.Contains(previous.Before.policy_sha256)&&!report.Contains("private-test-rule")&&!report.Contains("proxy-policy"),
            "report leaked a private policy");
        File.Copy(System.Reflection.Assembly.GetExecutingAssembly().Location,tool);
        using(var sha=System.Security.Cryptography.SHA256.Create())
            recovered.ToolHash=BitConverter.ToString(sha.ComputeHash(File.ReadAllBytes(tool))).Replace("-","").ToLowerInvariant();
        recovered.Config=Directory.CreateDirectory(Path.Combine(scratch,"cleanup test")).FullName;
        recovered.Node=new Setup.Launch();
        recovered.Phase="launch";
        Reject(()=>recovered.Restore(new Setup.UndoLog{Tx=recovered}),"expected cleanup failure");
        Require(recovered.Phase=="launch","continued rollback despite cleanup failure");
        File.AppendAllText(policy," ");
        Reject(()=>recovered.Before.RestorePolicy(tool),"摘要不符");
        File.Delete(policy);
        Reject(()=>recovered.Before.RestorePolicy(tool),"副本缺失");
        recovered.Before.policy_sha256=" --unsafe";
        Reject(()=>recovered.Before.RestorePolicy(tool),"摘要不符");
        Reject(()=>Setup.Transaction.Read(dir,config+"2",scratch),"不一致");
        var journal=Path.Combine(scratch,"journal.dat");
        var sealedData=File.ReadAllBytes(journal);
        sealedData[sealedData.Length-1]^=1;
        File.WriteAllBytes(journal,sealedData);
        bool refused=false;
        try{Setup.Transaction.Read(dir,config,scratch);}
        catch(System.Security.Cryptography.CryptographicException){refused=true;}
        Require(refused,"accepted modified journal");
        Reject(()=>Setup.Extract(dir,config,(n,s)=>{},undo=>{throw new Exception("fresh install interrupted");}),"fresh install interrupted");
        Require(!Directory.EnumerateFileSystemEntries(dir).Any(),"fresh retry blocked by setup leftovers");
        install();
        string shortcut=Path.Combine(root,"测试 shortcut.lnk");
        Setup.WriteShortcut(shortcut,dir);
        var linkBytes=File.ReadAllBytes(shortcut);
        Require(Setup.ShortcutMatches(shortcut,dir,true),"Unicode target, icon and working directory");
        Require(!Setup.ShortcutMatches(shortcut,dir+"-other",false),"foreign target");
        Require(linkBytes.SequenceEqual(File.ReadAllBytes(shortcut)),"examining a shortcut must never change it");
        Console.WriteLine("PASS Unicode shortcut target, icon, working directory and foreign target refusal");
        Require(File.ReadAllText(marker)==config&&File.ReadAllText(desktop)=="new"&&File.ReadAllText(doc)=="new","fresh install");
        Require(!File.Exists(writer)&&!File.Exists(key),"unexpected identity creation or lock leak");
        Directory.Delete(config,true);
        Reject(install,"原设备配置目录不存在");
        Require(!Directory.Exists(config),"missing profile recreated");
        Directory.CreateDirectory(config);
        File.WriteAllBytes(marker,new byte[]{255});
        Reject(install,"norain.profile");
        Require(File.ReadAllBytes(marker).SequenceEqual(new byte[]{255}),"invalid marker replaced");
        File.WriteAllText(marker,config+"\r\n");
        File.WriteAllText(desktop,"old");
        File.WriteAllText(cli,"old");
        File.WriteAllText(doc,"old");
        string prefs=Path.Combine(config,"desktop-reconnect");
        File.WriteAllText(prefs,"off");
        Action intact=()=>{
            Require(new[]{desktop,cli,doc}.All(p=>File.ReadAllText(p)=="old"),"incomplete rollback");
            Require(File.ReadAllText(marker)==config+"\r\n"&&File.ReadAllText(prefs)=="off","profile changed");
            Require(!Directory.EnumerateDirectories(dir,".stage-*").Any()&&!File.Exists(writer),"staging or lock leak");
        };
        Reject(()=>Setup.Extract(dir,config+"2",(n,s)=>{},noop),"配置路径与原安装不一致");
        File.WriteAllText(key,"unreadable");
        Reject(install,"预检未通过");
        Require(File.ReadAllText(key)=="unreadable","bad key replaced");
        File.Delete(key);
        intact();
        string control=Path.Combine(config,"control.key");
        var server=new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback,0);
        try{
            server.Start();
            File.WriteAllText(control,"{\"Addr\":\""+server.LocalEndpoint+"\",\"Token\":\""+new string('x',64)+"\"}");
            Reject(install,"control.key");
            Require(server.Pending(),"old control endpoint not checked");
        }finally{server.Stop();File.Delete(control);}
        intact();
        using(File.OpenRead(desktop))Reject(install,"无法独占");
        intact();
        using(var core=File.Open(Path.Combine(config,"core.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.ReadWrite)){
            core.Lock(0,1);
            Reject(install,"预检未通过");
        }
        File.WriteAllText(writer,"writer");
        Reject(install,"预检未通过");
        Require(File.ReadAllText(writer)=="writer","existing writer lock deleted");
        File.Delete(writer);
        intact();
        string seed=Path.Combine(root,"seed");
        var identity=new[]{"device.key","network.nri","membership.guard"};
        foreach(var name in identity)File.Copy(Path.Combine(seed,name),Path.Combine(config,name));
        Action sameIdentity=()=>{
            foreach(var name in identity)
                Require(File.ReadAllBytes(Path.Combine(seed,name)).SequenceEqual(File.ReadAllBytes(Path.Combine(config,name))),"changed "+name);
        };
        Reject(()=>Setup.Extract(dir,config,(n,s)=>{},undo=>{
            string stage=Directory.EnumerateDirectories(dir,".stage-*").Single();
            Require(File.Exists(Path.Combine(stage,"profile","manifest.json")),"missing snapshot manifest");
            foreach(var name in identity)
                Require(File.ReadAllBytes(Path.Combine(stage,"profile",name)).SequenceEqual(File.ReadAllBytes(Path.Combine(seed,name))),"recovery copy mismatch");
            throw new UnauthorizedAccessException("injected access denial");
        }),"injected access denial");
        intact();sameIdentity();
        bool undone=false;
        Reject(()=>Setup.Extract(dir,config,(n,s)=>{},undo=>{
            Require(File.Exists(writer)&&File.ReadAllText(desktop)=="new","commit order");
            undo.Push(()=>undone=true);
            throw new Exception("failure after switching");
        }),"failure after switching");
        Require(undone,"settings rollback skipped");
        intact();
        sameIdentity();
        install();
        sameIdentity();
        Require(File.ReadAllText(desktop)=="new"&&File.ReadAllText(doc)=="new","upgrade");
        Require(File.ReadAllText(marker)==config+"\r\n"&&File.ReadAllText(prefs)=="off","profile changed");
        FileStream busy=null;
        try{
            Reject(()=>Setup.Extract(dir,config,(n,s)=>{},undo=>{
                busy=File.OpenRead(desktop);
                throw new Exception("forced rollback conflict");
            }),"回滚未完成");
            var recovery=Directory.EnumerateDirectories(dir,".stage-*").Single();
            Require(File.Exists(Path.Combine(recovery,"previous","Norain-Desktop.exe")),"old binary removed");
            Reject(install,"恢复目录");
        }finally{if(busy!=null)busy.Dispose();}
        Reject(install,"已恢复");
        sameIdentity();
        Require(!Directory.EnumerateDirectories(dir,".stage-*").Any(),"recovery directory not cleaned");
        Console.WriteLine("Windows setup transaction checks passed.");
    }
}
