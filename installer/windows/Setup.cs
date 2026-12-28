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

sealed class Setup : Form {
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
    static readonly UTF8Encoding Utf8=new UTF8Encoding(false);
    static string ReadSetting(string key,string name){
        using(var r=Registry.CurrentUser.OpenSubKey(key))return r==null?"":r.GetValue(name,"").ToString();
    }
    static string DetectProfile(){
        string known=ReadSetting(Install,"Profile");
        if(known!=""&&Directory.Exists(known))return known;
        string line=ReadSetting(Run,"Norain3");
        int pos=line.IndexOf(" -login -dir ",StringComparison.OrdinalIgnoreCase);
        if(pos>0){
            string candidate=line.Substring(pos+13).Trim().Trim('"');
            if(Directory.Exists(candidate))return candidate;
        }
        string here=AppDomain.CurrentDomain.BaseDirectory;
        foreach(string d in new[]{Path.Combine(here,".norain"),Path.Combine(here,"Norain3-Windows",".norain"),Path.Combine(Environment.CurrentDirectory,".norain")})
            if(File.Exists(Path.Combine(d,"device.key")))return Path.GetFullPath(d);
        return Path.Combine(Local,@"Norain\profile");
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
        Text="安装 Norain 3.0";BackColor=Color.White;ForeColor=Dark;ClientSize=new Size(596,564);AutoScroll=true;
        var top=Put(this,new Panel{BackColor=Dark},0,0,596,102);
        TextAt(top,"Norain  3.0",30,11,400,48,22,Color.White,true);
        TextAt(top,"Windows x64     /     仅为当前用户安装",32,58,526,28,10,Color.FromArgb(161,232,209));
        Put(this,settings,32,118,532,280);
        string dir=ReadSetting(Install,"Directory");
        PathRow("安装目录",dest,dir==""?Path.Combine(Local,@"Programs\Norain3"):dir,0);
        PathRow("设备配置目录",profile,DetectProfile(),73);
        TextAt(settings,"可复用已有 .norain 文件夹。安装不会覆盖设备密钥或成员表。",0,142,532,28,9,Color.FromArgb(70,105,103));
        int y=176;
        foreach(var item in new[]{auto,path,shortcut}){Put(settings,item,0,y,530,30);y+=32;}
        auto.Text="登录 Windows 时自动启动 Norain";auto.Checked=ReadSetting(Run,"Norain3").Contains(" -login -dir ");
        path.Text="将 norain3 命令加入当前用户的 PATH";path.Checked=true;
        shortcut.Text="创建桌面和开始菜单快捷方式";shortcut.Checked=true;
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
        if(!Path.IsPathRooted(raw)||raw.IndexOfAny(new[]{';','"','\r','\n'})>=0)throw new Exception("请选择完整目录，路径中不能含分号或引号。");
        string p=Path.GetFullPath(raw);
        if(p==Path.GetPathRoot(p))throw new Exception("请选择专用子目录。");
        return p.TrimEnd('\\');
    }
    static void Extract(string dir,string config,Action<int,string> update){
        if(Directory.Exists(dir)&&Directory.EnumerateFileSystemEntries(dir).Any()&&
            !File.Exists(Path.Combine(dir,"norain.profile")))throw new Exception("安装目录已有其他文件。请选择空目录或已安装的 Norain 3 目录。");
        Directory.CreateDirectory(config);
        Directory.CreateDirectory(dir);
        string stage=Path.Combine(dir,".stage-"+Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(stage);
        var names=new List<string>();
        var committed=new List<string>();
        var backups=new Dictionary<string,string>();
        try{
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
                    foreach(var entry in archive.Entries){
                        string file=Path.GetFullPath(Path.Combine(stage,entry.FullName));
                        if(!file.StartsWith(stage+"\\",StringComparison.OrdinalIgnoreCase))throw new Exception("安装路径异常。");
                        Directory.CreateDirectory(Path.GetDirectoryName(file));names.Add(entry.FullName);
                        using(var src=entry.Open())using(var dst=File.Create(file)){
                            int n;
                            while((n=src.Read(buffer,0,buffer.Length))!=0){
                                dst.Write(buffer,0,n);current+=n;update(8+(int)(current*70/total),"正在安装  "+entry.Name);
                            }
                        }
                    }
                }
            }
            File.WriteAllText(Path.Combine(stage,"norain.profile"),config,Utf8);
            names.Add("norain.profile");
            foreach(string name in names){
                string target=Path.Combine(dir,name);
                Directory.CreateDirectory(Path.GetDirectoryName(target));
                if(File.Exists(target)){
                    string bak=Path.Combine(stage,Guid.NewGuid().ToString("N"));
                    File.Move(target,bak);backups.Add(target,bak);
                }
                File.Move(Path.Combine(stage,name),target);committed.Add(target);
            }
        }catch{
            foreach(string dest in committed)File.Delete(dest);
            foreach(var pair in backups)File.Move(pair.Value,pair.Key);
            throw;
        }finally{if(Directory.Exists(stage))Directory.Delete(stage,true);}
    }
    static void Link(string dir,string folder){
        Directory.CreateDirectory(folder);
        dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        string file=Path.Combine(folder,"Norain 3.lnk");
        dynamic link=shell.CreateShortcut(file);
        link.TargetPath=Path.Combine(dir,DesktopExe);link.WorkingDirectory=dir;
        link.IconLocation=link.TargetPath+",0";link.Save();
    }
    static void AddPath(string dir){
        using(var env=Registry.CurrentUser.CreateSubKey("Environment")){
            var current=(string)env.GetValue("Path","",RegistryValueOptions.DoNotExpandEnvironmentNames);
            if(current.Split(';').Any(x=>string.Equals(Environment.ExpandEnvironmentVariables(x.Trim().Trim('"')).TrimEnd('\\'),dir,StringComparison.OrdinalIgnoreCase)))return;
            env.SetValue("Path",current.TrimEnd(';')+(current.TrimEnd(';').Length>0?";":"")+dir,RegistryValueKind.ExpandString);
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
            string cmd="\""+Path.Combine(dir,DesktopExe)+"\" -login -dir "+(config.Contains(" ")?"\""+config+"\"":config);
            string old=ReadSetting(Run,"Norain3");
            bool managed=old.IndexOf("\\Norain-Desktop.exe\" -login -dir ",StringComparison.OrdinalIgnoreCase)>=0;
            if(auto.Checked&&old!=""&&!managed)throw new Exception("登录启动项已被其他程序使用。");
            if(auto.Checked&&cmd.Length>259)throw new Exception("登录启动路径过长。");
            if(managed&&!old.Equals(cmd,StringComparison.OrdinalIgnoreCase)&&
              MessageBox.Show(this,"现有 Norain 3 登录启动项将"+(auto.Checked?"改为新程序。":"被关闭。")+"是否继续？","Norain",MessageBoxButtons.OKCancel)!=DialogResult.OK)return;
            Progress(2,"正在校验安装包");
            await Task.Run(()=>Extract(dir,config,(n,s)=>Invoke(new Action(()=>Progress(n,s)))));
            using(var k=Registry.CurrentUser.CreateSubKey(Install)){k.SetValue("Directory",dir);k.SetValue("Profile",config);}
            Progress(82,"设置登录启动");
            using(var k=Registry.CurrentUser.CreateSubKey(Run)){
                if(auto.Checked)k.SetValue("Norain3",cmd);
                else if(managed)k.DeleteValue("Norain3",false);
            }
            Progress(89,"配置命令行");
            if(path.Checked)await Task.Run(()=>AddPath(dir));
            Progress(95,"配置快捷方式");
            if(shortcut.Checked){
                Link(dir,Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
                Link(dir,Environment.GetFolderPath(Environment.SpecialFolder.Programs));
            }
            done=true;Progress(100,"安装完成。新打开的终端可使用更新后的 PATH。");start.Text="完成";cancel.Visible=false;
        }catch(Exception ex){
            report.Text="安装未完成";MessageBox.Show(this,ex.Message,"Norain 安装",MessageBoxButtons.OK,MessageBoxIcon.Warning);
        }finally{busy=false;start.Enabled=cancel.Enabled=true;settings.Enabled=!done;}
    }
    [STAThread] static int Main(string[] args){
        Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
        if(args.Length==2&&args[0]=="--check"){
            try{
                string folder=Full(args[1]);if(Directory.Exists(folder))return 2;
                Extract(folder,Path.Combine(folder,"test-profile"),(n,s)=>{});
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
