using System;
using System.IO;
using System.Drawing;
using System.Linq;
using System.Text;
using System.Reflection;
using System.Diagnostics;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Collections.Generic;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

sealed partial class Setup : Form {
    const string Run=@"Software\Microsoft\Windows\CurrentVersion\Run";
    const string Install=@"Software\Norain\3";
    const string DesktopExe="Norain-Desktop.exe";
    static readonly Color Green=Color.FromArgb(13,114,96),Dark=Color.FromArgb(18,59,63);
    static readonly string Local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
    readonly TextBox dest=new TextBox(),profile=new TextBox();
    readonly CheckBox auto=new CheckBox(),path=new CheckBox(),shortcut=new CheckBox();
    readonly Label report=new Label(),percent=new Label();
    readonly ProgressBar bar=new ProgressBar();
    readonly Button start=new Button(),cancel=new Button();
    readonly Panel settings=new Panel();
    bool busy,done;
    static readonly UTF8Encoding Utf8=new UTF8Encoding(false,true);
    static string ReadProfile(string marker){
        try{return Utf8.GetString(File.ReadAllBytes(marker)).TrimStart('\uFEFF').Trim();}
        catch(DecoderFallbackException){throw new IOException("无法读取 UTF-8 格式的 norain.profile，请核对原配置路径。");}
    }
    static string ReadSetting(string key,string name){
        using(var r=Registry.CurrentUser.OpenSubKey(key))return r==null?"":r.GetValue(name,"").ToString();
    }
    static string DetectProfile(){
        string known=ReadSetting(Install,"Profile");
        if(known!="")return known;
        string dir=ReadSetting(Install,"Directory");
        if(dir!=""){
            string marker=Path.Combine(dir,"norain.profile");
            if(File.Exists(marker)){
                try{return ReadProfile(marker);}
                catch(IOException){return "";}
                catch(UnauthorizedAccessException){return "";}
            }
        }
        string line=ReadSetting(Run,"Norain3");
        int pos=line.IndexOf(" -login -dir ",StringComparison.OrdinalIgnoreCase);
        if(pos>0){
            string candidate=line.Substring(pos+13).Trim().Trim('"');
            if(Path.IsPathRooted(candidate))return candidate;
        }
        string here=AppDomain.CurrentDomain.BaseDirectory;
        string fallback=Path.Combine(Local,@"Norain\profile");
        var candidates=new[]{Path.Combine(here,".norain"),Path.Combine(here,"Norain3-Windows",".norain"),Path.Combine(Environment.CurrentDirectory,".norain"),fallback}
            .Where(d=>File.Exists(Path.Combine(d,"device.key"))||File.Exists(Path.Combine(d,"network.nri")))
            .Select(Path.GetFullPath).Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
        if(candidates.Length>1)return "";
        return candidates.FirstOrDefault()??fallback;
    }
    static T Put<T>(Control c,T v,int x,int y,int w,int h) where T:Control{
        v.SetBounds(x,y,w,h);c.Controls.Add(v);return v;
    }
    static Label TextAt(Control p,string s,int x,int y,int w,int h,float size,Color fg,bool bold=false){
        return Put(p,new Label{Text=s,ForeColor=fg,Font=new Font("Microsoft YaHei UI",size,bold?FontStyle.Bold:FontStyle.Regular),TextAlign=ContentAlignment.MiddleLeft,BackColor=Color.Transparent},x,y,w,h);
    }
    static Button Style(Button b,string label,bool primary=false){
        b.Text=label;b.FlatStyle=FlatStyle.Flat;b.FlatAppearance.BorderSize=0;b.Cursor=Cursors.Hand;
        b.ForeColor=primary?Color.White:Green;b.BackColor=primary?Green:Color.FromArgb(229,241,238);return b;
    }
    void PathRow(string name,TextBox t,string initial,int y){
        TextAt(settings,name,0,y,520,26,10,Dark,true);
        t.Text=initial;t.AutoSize=false;Put(settings,t,0,y+31,438,31);
        Put(settings,Style(new Button(),"浏览…"),448,y+30,84,33).Click+=(s,e)=>{
            using(var d=new FolderBrowserDialog{Description=name,SelectedPath=t.Text}){
                if(d.ShowDialog(this)==DialogResult.OK)t.Text=d.SelectedPath;
            }
        };
    }
    Setup(){
        SuspendLayout();
        AutoScaleMode=AutoScaleMode.Dpi;AutoScaleDimensions=new SizeF(96,96);
        Font=new Font("Microsoft YaHei UI",10);Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        StartPosition=FormStartPosition.CenterScreen;FormBorderStyle=FormBorderStyle.FixedSingle;MaximizeBox=false;
        Text="安装 Norain 3.3.1";BackColor=Color.White;ForeColor=Dark;ClientSize=new Size(596,564);AutoScroll=true;
        var top=Put(this,new Panel{BackColor=Dark},0,0,596,102);
        TextAt(top,"Norain  3.3.1",30,11,400,48,22,Color.White,true);
        TextAt(top,"Windows x64     /     仅为当前用户安装",32,58,526,28,10,Color.FromArgb(161,232,209));
        Put(this,settings,32,118,532,280);
        string dir=ReadSetting(Install,"Directory");
        PathRow("安装目录",dest,dir==""?Path.Combine(Local,@"Programs\Norain3"):dir,0);
        PathRow("设备配置目录",profile,DetectProfile(),73);
        TextAt(settings,profile.Text==""?"无法唯一确定设备目录，请核对后手动选择原配置。":"原位升级会短暂重启运行中的节点。正在进行的会话可能中断。",0,142,532,28,9,Color.FromArgb(70,105,103));
        int y=176;
        foreach(var item in new[]{auto,path,shortcut}){Put(settings,item,0,y,530,30);y+=32;}
        auto.Text="登录 Windows 时自动启动 Norain";auto.Checked=ReadSetting(Run,"Norain3").Contains(" -login -dir ");
        path.Text="将 norain3 命令加入当前用户的 PATH";path.Checked=dir=="";
        shortcut.Text="创建桌面和开始菜单快捷方式";shortcut.Checked=dir=="";
        Put(this,report,32,404,460,34);report.AutoEllipsis=true;report.Text="准备安装";report.TextAlign=ContentAlignment.MiddleLeft;
        Put(this,percent,488,404,76,34);percent.Text="0%";percent.TextAlign=ContentAlignment.MiddleRight;
        Put(this,bar,32,443,532,10);bar.Style=ProgressBarStyle.Continuous;
        Put(this,Style(cancel,"取消"),302,488,106,44).Click+=(s,e)=>Close();
        Put(this,Style(start,"开始安装",true),420,488,144,44).Click+=async(s,e)=>await BeginSetup();
        FormClosing+=(s,e)=>{if(busy)e.Cancel=true;};
        Load+=(s,e)=>{
            var area=Screen.FromHandle(Handle).WorkingArea;
            if(Height>area.Height-12){AutoScrollMinSize=ClientSize;Height=area.Height-12;Top=area.Top+6;}
        };
        ResumeLayout(true);
    }
    void Progress(int n,string text){bar.Value=n;percent.Text=n+"%";report.Text=text;}
    static string Full(string raw){
        if(!Path.IsPathRooted(raw)||Path.GetPathRoot(raw).Length<3||raw.IndexOfAny(new[]{';','"','\r','\n'})>=0)throw new Exception("请选择完整目录，路径中不能含分号或引号。");
        string p=Path.GetFullPath(raw);
        if(p==Path.GetPathRoot(p))throw new Exception("请选择专用子目录。");
        return p.TrimEnd('\\');
    }
    static bool Same(string a,string b){return string.Equals(a,b,StringComparison.OrdinalIgnoreCase);}
    static void CheckProfile(string previous,string config){
        if(!Same(Full(previous),config))throw new Exception("配置路径与原安装不一致。请核对原设备配置目录，安装器不会自动迁移或切换身份。");
        if(!Directory.Exists(config))throw new Exception("原设备配置目录不存在或无法访问。请先恢复该目录，再运行升级。");
    }
    static void Preflight(string stage,string config,bool offline){
        var info=new ProcessStartInfo(Path.Combine(stage,"norain3.exe"),"-dir \""+config+"\" upgrade check "+(offline?"-offline ":"")+"-allow-empty"){
            WorkingDirectory=stage,UseShellExecute=false,CreateNoWindow=true,RedirectStandardError=true,
            StandardErrorEncoding=Utf8,RedirectStandardOutput=true
        };
        using(var proc=Process.Start(info)){
            proc.BeginOutputReadLine();
            var message=proc.StandardError.ReadToEndAsync();
            if(!proc.WaitForExit(30000)){
                try{proc.Kill();}catch(InvalidOperationException){}
                throw new Exception("升级预检超时，未替换程序。");
            }
            if(proc.ExitCode!=0)throw new Exception("升级预检未通过，请先退出托盘程序和后台节点并核对配置。\n"+message.Result.Trim());
        }
    }
    static List<string> Unpack(string stage,Action<int,string> update){
        var names=new List<string>();
        var asm=Assembly.GetExecutingAssembly();
        var resource=asm.GetManifestResourceNames().Single(x=>x.StartsWith("payload."));
        using(var stream=asm.GetManifestResourceStream(resource)){
            using(var sha=SHA256.Create()){
                var got=BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","");
                if("payload."+got!=resource)throw new Exception("安装数据校验失败。");
            }
            stream.Position=0;update(8,"已校验安装包");
            using(var archive=new ZipArchive(stream,ZipArchiveMode.Read)){
                long total=archive.Entries.Sum(x=>x.Length),current=0;var buffer=new byte[256*1024];
                CheckRoom(stage,checked(total+archive.Entries.Single(e=>e.FullName=="norain3.exe").Length+8L*1024*1024));
                foreach(var entry in archive.Entries){
                    string file=Path.GetFullPath(Path.Combine(stage,entry.FullName));
                    if(Path.IsPathRooted(entry.FullName)||entry.FullName.Contains(":")||
                       !file.StartsWith(stage+"\\",StringComparison.OrdinalIgnoreCase)||
                       !Same(file,Path.Combine(stage,entry.FullName.Replace('/','\\'))))throw new Exception("安装路径异常。");
                    Directory.CreateDirectory(Path.GetDirectoryName(file));names.Add(entry.FullName);
                    using(var src=entry.Open())using(var dst=File.Open(file,FileMode.CreateNew)){
                        int n;
                        while((n=src.Read(buffer,0,buffer.Length))!=0){
                            dst.Write(buffer,0,n);current+=n;update(8+(int)(current*64/total),"正在暂存  "+entry.Name);
                        }
                        dst.Flush(true);
                    }
                }
            }
        }
        if(!names.Contains("norain3.exe")||!names.Contains(DesktopExe)||names.Contains("norain.profile",StringComparer.OrdinalIgnoreCase))
            throw new Exception("安装包内容不完整或包含设备配置。");
        return names;
    }
    static FileStream OwnCore(string config){
        var file=File.Open(Path.Combine(config,"core.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.ReadWrite);
        try{file.Lock(0,1);return file;}
        catch{file.Dispose();throw new IOException("配置目录已被占用，请先退出后台节点。");}
    }
    // Keep old executables inaccessible until all entry points are updated.
    internal static FileStream GuardBinary(string target){
        // A process exit or file scanner can leave a transient sharing violation.
        // Retry only that condition, always requesting the same exclusive access.
        var elapsed=Stopwatch.StartNew();
        for(int wait=40;;wait=Math.Min(300,wait*2)){
            try{return File.Open(target,FileMode.Open,FileAccess.ReadWrite,FileShare.Delete);}
            catch(IOException ex){
                if((ex.HResult&0xffff)!=32||elapsed.ElapsedMilliseconds>=3000)
                    throw new IOException("程序正在运行或无法独占 "+target+"，请先完全退出桌面和后台节点。",ex);
                System.Threading.Thread.Sleep(wait);
            }
        }
    }
    internal static void Extract(string dir,string config,Action<int,string> update,Action<Stack<Action>> configure){
        dir=Full(dir);config=Full(config);
        Directory.CreateDirectory(dir);
        Plain(dir);
        string setupLock=Path.Combine(dir,".norain-setup.lock");
        using(var installer=OwnFile(setupLock,config)){
            Recover(dir,config,update);
            string marker=Path.Combine(dir,"norain.profile");
            bool upgrade=File.Exists(marker);
            if(upgrade){Plain(marker);CheckProfile(ReadProfile(marker),config);}
            else if(Directory.EnumerateFileSystemEntries(dir).Any(f=>!Same(f,setupLock)))
                throw new Exception("安装目录已有其他文件。请选择空目录或已安装的 Norain 3 目录。");
            if(Directory.Exists(config))Plain(config);
            string stage=Path.Combine(dir,".stage-"+Guid.NewGuid().ToString("N"));
            string payload=Path.Combine(stage,"new");
            var tx=new Transaction{Dir=dir,Config=config,Stage=stage};
            var undo=new UndoLog{Tx=tx};
            bool retain=false;
            Process started=null;
            PrivateFolder(stage);
            try{
                tx.Save("prepare");
                Directory.CreateDirectory(payload);
                var names=Unpack(payload,update);
                string tool=Path.Combine(stage,"probe.exe");
                File.Copy(Path.Combine(payload,"norain3.exe"),tool);
                tx.ToolHash=Digest(tool);
                CheckRoom(dir,checked(StateSize(config)*2+8L*1024*1024));
                update(74,"核实设备身份、程序归属和配置版本");
                if(upgrade&&File.Exists(Path.Combine(config,"control.key"))){
                    try{tx.Node=Launch.Find(dir,config);}
                    catch(Exception e){
                        // Legacy preflight makes only an unauthenticated loopback probe.
                        try{Preflight(payload,config,true);}
                        catch(Exception probe){throw new IOException("无法确认 control.key 归属，未停止进程。"+e.Message+"\n"+probe.Message,probe);}
                        throw new IOException("无法确认 control.key 归属，未停止进程。"+e.Message,e);
                    }
                }
                if(upgrade)Launch.Exclusive(dir,tx.Node);
                if(tx.Node!=null){
                    tx.Before=Inspect(tool,config,"check -live -allow-empty");
                    if(tx.Node.Desktop&&(tx.Before.state=="empty"||tx.Before.state=="pending"||tx.Before.state=="revoked"))
                        throw new IOException("当前桌面尚未入网、已退网或成员资格已撤销。请从托盘选择“退出并停止节点”，保留原配置后再升级。");
                    var health=Inspect(tool,config,"health -pid "+tx.Node.Pid+Health.SavePolicy(tool)+" -install");
                    health.RestorePolicy(tool); // Verify any saved policy before stopping the original process.
                    tx.Before.Match(health);tx.Before=health;
                    tx.OriginalImageHash=Digest(tx.Node.Image(dir));
                    tx.Save("stop");
                    update(76,"正在正常停止已确认的原节点，保留启动参数");
                    tx.Node.Stop(tool,dir,config);
                }
                var before=Inspect(tool,config,"check -offline -allow-empty");
                if(tx.Before!=null)tx.Before.Match(before);else tx.Before=before;
                if(!upgrade)Directory.CreateDirectory(config);
                using(var core=OwnCore(config))
                using(var writer=OwnFile(Path.Combine(config,"write.lock"),stage)){
                    tx.Before.Match(Inspect(tool,config,"check -allow-empty"));
                    if(upgrade)CheckProfile(ReadProfile(marker),config);
                    else{
                        File.WriteAllText(Path.Combine(payload,"norain.profile"),config,Utf8);
                        names.Add("norain.profile");
                    }
                    update(79,"正在验证私有配置快照");
                    Cli(tool,config,"upgrade snapshot -out "+Quote(Path.Combine(stage,"profile")));
                    update(81,"切换程序并复核原配置");
                    tx.Switch(names,configure,undo);
                }
                bool pending=false;
                if(tx.Node!=null){
                    update(96,"使用原参数恢复节点并核对身份、地址与本地服务");
                    tx.Save("launch");
                    started=tx.Node.Start(dir,config);
                    tx.NewPID=started.Id;tx.NewStarted=started.StartTime.ToUniversalTime().Ticks;
                    tx.Save("launch");
                    var after=tx.Node.Verify(started,tool,dir,config,tx.Before);
                    pending=after.verification=="pending"||after.peers_online<tx.Before.peers_online||
                        tx.Before.exit_ready&&!after.exit_ready||tx.Before.proxy_active&&!after.proxy_active;
                }
                tx.Save("complete");
                bool logged=tx.Record(pending?"pending":tx.Node==null?"offline":"ready");
                string status=pending?"节点已恢复，外部连接或代理出口待验证。":
                    tx.Node==null?"安装完成。原先关闭的节点保持关闭。":"升级完成。原节点已恢复并通过本地检查。";
                update(100,status+(logged?"":" 未能写入报告。"));
            }catch(Exception ex){
                if(tx.Phase=="complete")throw new IOException("程序已切换并验证，结果显示失败。"+ex.Message,ex);
                try{
                    if(tx.Phase!=null&&tx.Phase!="prepare"&&tx.Phase!="complete"){
                        update(97,"升级失败，正在恢复旧程序和原运行状态");
                        if(started!=null&&!started.HasExited&&Listener(config)==0&&!started.WaitForExit(5000)&&Listener(config)==0)
                            throw new IOException("新进程仍在退出，无法确认程序归属。");
                        tx.Restore(undo);
                        tx.Save("complete");
                        tx.Record("rolled_back");
                    }
                }catch(Exception problem){
                    retain=true;
                    throw new IOException(ex.Message+"\n回滚未完成，已保留恢复目录 "+stage+"\n"+problem.Message,ex);
                }
                if(tx.Node!=null&&tx.Phase=="complete")
                    throw new IOException(ex.Message+"\n已恢复原程序和节点，请检查连接状态。",ex);
                throw;
            }finally{
                if(started!=null)started.Dispose();
                if(!retain&&Directory.Exists(stage))Directory.Delete(stage,true);
            }
        }
    }
    static void Link(string dir,string folder,Stack<Action> undo){
        Directory.CreateDirectory(folder);
        string file=Path.Combine(folder,"Norain 3.lnk");
        var tx=((UndoLog)undo).Tx;
        if(File.Exists(file)){
            if(!ShortcutMatches(file,dir,false))throw new IOException("已有其他快捷方式，请取消创建快捷方式或先处理 "+file);
            return;
        }
        string draft=Path.Combine(tx.Stage,Guid.NewGuid().ToString("N")+".lnk");
        WriteShortcut(draft,dir);
        tx.Links.Add(new FileChange{Name=file,NewHash=Digest(draft)});
        tx.Save(tx.Phase);
        File.Copy(draft,file,false);
    }
    static void SetValue(string key,string name,string value,Stack<Action> undo,RegistryValueKind kind=RegistryValueKind.String){
        using(var k=Registry.CurrentUser.CreateSubKey(key)){
            var old=k.GetValue(name,null,RegistryValueOptions.DoNotExpandEnvironmentNames);
            if(object.Equals(old,value))return;
            var oldKind=old==null?RegistryValueKind.None:k.GetValueKind(name);
            if(old!=null&&!(old is string))throw new IOException("保留非文本类型的注册表值 "+name);
            ((UndoLog)undo).Tx.SaveSetting(key,name,(string)old,value,oldKind,kind);
            if(value==null)k.DeleteValue(name,false);else k.SetValue(name,value,kind);
            k.Flush();
        }
    }
    static void AddPath(string dir,Stack<Action> undo){
        using(var env=Registry.CurrentUser.CreateSubKey("Environment")){
            var current=(string)env.GetValue("Path","",RegistryValueOptions.DoNotExpandEnvironmentNames);
            if(current.Split(';').Any(x=>string.Equals(Environment.ExpandEnvironmentVariables(x.Trim().Trim('"')).TrimEnd('\\'),dir,StringComparison.OrdinalIgnoreCase)))return;
            SetValue(Install,"AddedPath",dir,undo);
            SetValue("Environment","Path",current.TrimEnd(';')+(current.TrimEnd(';').Length>0?";":"")+dir,undo,RegistryValueKind.ExpandString);
        }
        IntPtr result;SendMessageTimeout(new IntPtr(0xffff),0x1a,IntPtr.Zero,"Environment",2,1000,out result);
    }
    [System.Runtime.InteropServices.DllImport("user32.dll",CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
    static extern IntPtr SendMessageTimeout(IntPtr hwnd,int msg,IntPtr w,string l,int flags,int timeout,out IntPtr result);
    async Task BeginSetup(){
        if(done){Close();return;}
        busy=true;start.Enabled=cancel.Enabled=settings.Enabled=false;
        try{
            string dir=Full(dest.Text),config=Full(profile.Text);
            string installed=ReadSetting(Install,"Directory"),known=ReadSetting(Install,"Profile");
            if(installed!=""&&!Same(Full(installed),dir))
                throw new IOException("已有 Norain 安装。原位升级请使用原目录 "+installed+"，避免留下两套启动入口。");
            if(known!="")CheckProfile(known,config);
            string cmd="\""+Path.Combine(dir,DesktopExe)+"\" -login -dir "+(config.Contains(" ")?"\""+config+"\"":config);
            string old=ReadSetting(Run,"Norain3");
            bool managed=old.IndexOf("\\Norain-Desktop.exe\" -login -dir ",StringComparison.OrdinalIgnoreCase)>=0;
            if(auto.Checked&&old!=""&&!managed)throw new Exception("登录启动项已被其他程序使用。");
            if(auto.Checked&&cmd.Length>259)throw new Exception("登录启动路径过长。");
            if(managed&&(!auto.Checked||!Same(old,cmd))&&
              MessageBox.Show(this,"现有 Norain 3 登录启动项将"+(auto.Checked?"改为新程序。":"被关闭。")+"是否继续？","Norain",MessageBoxButtons.OKCancel)!=DialogResult.OK)return;
            Progress(2,"正在校验安装包");
            bool login=auto.Checked,add=path.Checked,links=shortcut.Checked;
            Action<int,string> update=(n,s)=>Invoke(new Action(()=>Progress(n,s)));
            await Task.Run(()=>Extract(dir,config,update,undo=>{
                if(ReadSetting(Install,"Directory")!=installed||ReadSetting(Install,"Profile")!=known||ReadSetting(Run,"Norain3")!=old)
                    throw new IOException("安装期间检测到配置变更，请重新打开安装器后核对。");
                SetValue(Install,"Directory",dir,undo);
                SetValue(Install,"Profile",config,undo);
                const string uninstall=@"Software\Microsoft\Windows\CurrentVersion\Uninstall\Norain3";
                string gui=Path.Combine(dir,DesktopExe);
                string uninstallCommand="\""+gui+"\" -uninstall";
                var existing=ReadSetting(uninstall,"UninstallString");
                if(existing!=""&&!String.Equals(existing,uninstallCommand,StringComparison.OrdinalIgnoreCase))
                    throw new IOException("该卸载入口已由其他安装使用。");
                SetValue(uninstall,"DisplayName","Norain 3",undo);
                SetValue(uninstall,"Publisher","Umpluviel",undo);
                SetValue(uninstall,"DisplayVersion","3.3.1",undo);
                SetValue(uninstall,"DisplayIcon",gui,undo);
                SetValue(uninstall,"UninstallString",uninstallCommand,undo);
                update(85,"设置登录启动");
                if(login||managed)SetValue(Run,"Norain3",login?cmd:null,undo);
                update(89,"配置快捷方式");
                if(links)Invoke(new Action(()=>{
                    Link(dir,Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),undo);
                    Link(dir,Environment.GetFolderPath(Environment.SpecialFolder.Programs),undo);
                }));
                update(95,"配置命令行");
                if(add)AddPath(dir,undo);
            }));
            done=true;start.Text="完成";cancel.Visible=false;
        }catch(Exception ex){
            report.Text="安装未完成";MessageBox.Show(this,ex.Message,"Norain 安装",MessageBoxButtons.OK,MessageBoxIcon.Warning);
        }finally{busy=false;start.Enabled=cancel.Enabled=true;settings.Enabled=!done;}
    }
    [STAThread] static int Main(string[] args){
        Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
        if(args.Length==2&&args[0]=="--check"){
            try{
                string folder=Full(args[1]);if(Directory.Exists(folder))return 2;
                Extract(folder,Path.Combine(folder,"test-profile"),(n,s)=>{},undo=>{});
                using(var form=new Setup()){
                    form.ShowInTaskbar=false;form.StartPosition=FormStartPosition.Manual;form.Location=new Point(-30000,-30000);form.Show();form.Update();
                    using(var b=new Bitmap(form.Width,form.Height)){form.DrawToBitmap(b,form.ClientRectangle);b.Save(Path.Combine(folder,"setup.png"),System.Drawing.Imaging.ImageFormat.Png);}
                    form.Close();
                }
                return 0;
            }catch{return 1;}
        }
        Application.Run(new Setup());return 0;
    }
}
