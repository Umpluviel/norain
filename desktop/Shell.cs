using System;
using System.IO;
using System.Linq;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace Norain {
    internal static class Program {
        internal const string Version="3.3.1";
        // During handoff the installer waits for an actual healthy core.
        // A modal startup error in the tray would prevent automatic rollback.
        internal static readonly string Restore=Environment.GetEnvironmentVariable("NORAIN_UPGRADE_RESTORE");
        internal static bool Recovering {get{return Restore=="1"||Restore=="tray";}}
        internal static void StartupFailure(string error){
            Environment.ExitCode=1;
            if(!Recovering)MessageBox.Show(error,"Norain 启动失败",MessageBoxButtons.OK,MessageBoxIcon.Warning);
        }
        static void Maintain(string profile,string action){
            var core=Path.Combine(Path.GetDirectoryName(Host.Install()),"norain3.exe");
            var root=action.StartsWith("recover",StringComparison.Ordinal)?"":" -root "+Host.Arg(AppDomain.CurrentDomain.BaseDirectory);
            var args="-dir "+Host.Arg(profile)+" "+action+root+" -apply -ui";
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(core,args){UseShellExecute=true,WindowStyle=System.Diagnostics.ProcessWindowStyle.Hidden,Verb="runas"});
        }
        [STAThread] static void Main(string[] args) {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.ThreadException+=(s,e)=>MessageBox.Show(e.Exception.Message,"Norain");
            try {
                if(args.Length==1&&args[0]=="-uninstall"){
                    var action=MaintenanceMenu.Choose(null,true,false);
                    if(action!=null)Maintain(Host.DefaultFolder(AppDomain.CurrentDomain.BaseDirectory),action);
                    return;
                }
                bool restart,userspace;
                string maintenance=null,folder=null;
                using(var host=new Host(args)) using(var session=new DesktopSession(host.Folder)){
                    if(!session.First)return;
                    using(var form=new Shell(host)){
                        form.Load+=(s,e)=>session.Listen(form);
                        Application.Run(form);restart=form.RequestTun;userspace=form.RequestUserspace;maintenance=form.Maintenance;folder=host.Folder;
                        if(restart||userspace||(maintenance!=null&&maintenance!="recover -force")||form.StopOnExit)host.StopResumed();
                    }
                }
                if(maintenance!=null){Maintain(folder,maintenance);return;}
                var plain=args.Where(x=>x!="-tun"&&x!="-skip-auto-tun").Concat(new[]{"-skip-auto-tun"}).Select(Host.Arg);
                if(userspace)System.Diagnostics.Process.Start(Application.ExecutablePath,string.Join(" ",plain));
                if(restart){
                    var next=args.Where(x=>x!="-tun").Concat(new[]{"-tun"}).Select(Host.Arg);
                    try{System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Application.ExecutablePath,string.Join(" ",next)){UseShellExecute=true,Verb="runas"});}
                    catch(System.ComponentModel.Win32Exception){System.Diagnostics.Process.Start(Application.ExecutablePath,string.Join(" ",plain));}
                }
            }
            catch(Exception e){StartupFailure(e.Message);}
        }
    }
    sealed class Card : Panel {
        public Card(){DoubleBuffered=true;BackColor=Color.White;ResizeRedraw=true;}
        protected override void OnPaint(PaintEventArgs e){
            base.OnPaint(e);
            using(var p=new Pen(Color.FromArgb(219,229,228))) e.Graphics.DrawRectangle(p,0,0,Width-1,Height-1);
        }
    }
    sealed partial class Shell : Form {
        static readonly Color Ink=Color.FromArgb(21,49,55), Pale=Color.FromArgb(239,246,244),
          Muted=Color.FromArgb(82,111,115), Accent=Color.FromArgb(13,114,96),
          Navy=Color.FromArgb(19,52,58), Mint=Color.FromArgb(117,232,191), Red=Color.FromArgb(166,59,45);
        static Font Face(float px,bool bold=false){return new Font("Microsoft YaHei UI",px,bold?FontStyle.Bold:FontStyle.Regular,GraphicsUnit.Pixel);}
        static readonly Color Sea=Color.FromArgb(18,59,63);
        readonly Host host;
        CheckBox login;
        public bool RequestTun,RequestUserspace;
        public string Maintenance;
        void BeginMaintenance(bool menu){
            if(busy){Note("请先结束当前操作。",true);return;}
            if(menu){
                bool installed=host.IsPrimary&&File.Exists(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"norain.profile"));
                Maintenance=MaintenanceMenu.Choose(this,installed,host.Attach);
                if(Maintenance==null)return;
            }else{
                if(host.Attach){Note("请先退出独立节点，或在卸载与恢复中选择强制恢复。",true);return;}
                if(!Ask("将退出当前节点，恢复系统网络并关闭代理自动接管。继续？"))return;
                Maintenance="recover";
            }
            Quit();
        }
        bool prompted;
        ProgressBar waiting;
        async void ToggleTunnel(){
            if(busy||host.Attach)return;
            if(state==null||!state.System){RestartTun();return;}
            if(!Ask("将停止代理、恢复系统网络并重新启动为用户态节点。现有连接会中断，保留设备和成员信息。是否继续？"))return;
            busy=true;WaitFor("正在停止代理并释放系统网卡…");
            try{
                await host.Request(new{Action="stop"});
                RequestUserspace=true;Quit();
            }catch(Exception ex){Note(ex.Message,true);}
            finally{busy=false;if(!closing)WaitFor(null);}
        }
        void WaitFor(string label){
            waiting.Visible=label!=null;
            if(label!=null){Note(label);clearAt=DateTime.MaxValue;waiting.Update();message.Update();}
            else if(clearAt==DateTime.MaxValue)clearAt=DateTime.MinValue;
        }
        static string Operation(object q){
            var p=q.GetType().GetProperty("Action");
            switch(p==null?"":p.GetValue(q,null) as string){
                case "use":return "正在验证出口并启用代理…";
                case "stop":return "正在恢复系统网络…";
                case "measure":return "正在测试授权出口…";
                case "withdraw":case "resume-provider":case "provide":return "正在更新本机出口…";
                case "send":return "正在校验文件并创建传输任务…";
                case "join":case "invite":case "remove":case "leave":return "正在更新网络成员…";
                default:return "正在处理，请稍候…";
            }
        }
        void RestartTun(){
            if(!CanStartTun())return;
            if(host.Attach||!Ask("将停止当前节点，并请求管理员权限启用系统网卡。现有连接将中断。若已保存启用中的代理设置，重启后将尝试恢复。是否继续？"))return;
            RequestTun=true;Close();
        }
        readonly Timer timer=new Timer{Interval=1700};
        readonly Panel[] pages=new Panel[4];
        readonly Button[] nav=new Button[4];
        readonly string[] tabs={"虚拟组网","网络代理","文件互传","设置"};
        readonly string[] icons={"\uE968","\uE774","\uE8B7","\uE713"};
        Label title,chip,health,message;
        Snapshot state;
        bool refreshing,closing,busy;
        DateTime clearAt;
        const AnchorStyles Wide=AnchorStyles.Left|AnchorStyles.Right|AnchorStyles.Top;
        const AnchorStyles RightTop=AnchorStyles.Top|AnchorStyles.Right;
        static T Add<T>(Control p,T c,int x,int y,int w,int h) where T:Control {
            c.SetBounds(x,y,w,h);p.Controls.Add(c);return c;
        }
        static Label Txt(Control p,string text,int x,int y,int w,int height=25,float px=14,bool bold=false,Color? color=null){
            return Add(p,new Label{Text=text,AutoEllipsis=true,TextAlign=ContentAlignment.MiddleLeft,ForeColor=color??Ink,Font=Face(px,bold),UseMnemonic=false,BackColor=Color.Transparent},x,y,w,height);
        }
        static Button Btn(Control p,string label,int x,int y,int w,Action click,bool main=false,int h=36) {
            var b=Add(p,new Button{Text=label,BackColor=main?Accent:Pale,ForeColor=main?Color.White:Accent,Cursor=Cursors.Hand,
                FlatStyle=FlatStyle.Flat,Font=Face(14,true),UseMnemonic=false},x,y,w,h);
            b.FlatAppearance.BorderSize=0;
            if(main)b.EnabledChanged+=(s,e)=>b.BackColor=b.Enabled?Accent:Color.FromArgb(213,229,225);
            b.Click+=(s,e)=>click();return b;
        }
        static TextBox Input(Control p,int x,int y,int w,int h=31,bool multi=false){
            var v=Add(p,new TextBox{Multiline=multi,AutoSize=false,BorderStyle=BorderStyle.FixedSingle,Font=Face(15),ForeColor=Ink,ScrollBars=multi?ScrollBars.Vertical:ScrollBars.None},x,y,w,h);
            v.Height=h;return v;
        }
        static ComboBox Pick(Control p,int x,int y,int w){
            var list=Add(p,new ComboBox{DropDownStyle=ComboBoxStyle.DropDownList,Font=Face(15),ForeColor=Ink,IntegralHeight=false,DropDownHeight=210,DrawMode=DrawMode.OwnerDrawFixed,ItemHeight=24},x,y,w,34);
            list.DrawItem+=(sender,e)=>{
                e.DrawBackground();
                if(e.Index<0||e.Index>=list.Items.Count)return;
                var rect=e.Bounds;rect.Inflate(-3,0);
                TextRenderer.DrawText(e.Graphics,list.Items[e.Index].ToString(),list.Font,rect,e.ForeColor,TextFormatFlags.VerticalCenter|TextFormatFlags.EndEllipsis|TextFormatFlags.NoPrefix|TextFormatFlags.SingleLine);
                e.DrawFocusRectangle();
            };
            return list;
        }
        static Card Box(Control p,int x,int y,int w,int h,string caption){
            var c=Add(p,new Card(),x,y,w,h);
            if(caption!="")Txt(c,caption,22,14,w-44,32,18,true);
            return c;
        }
        static ListView Grid(Control p,int x,int y,int w,int h,params string[] headings){
            var v=Add(p,new ListView{View=View.Details,FullRowSelect=true,HideSelection=false,MultiSelect=false,HeaderStyle=ColumnHeaderStyle.Nonclickable,
              Font=Face(14),ForeColor=Ink,BorderStyle=BorderStyle.None,SmallImageList=new ImageList{ImageSize=new Size(1,35)}},x,y,w,h);
            foreach(var t in headings){var a=t.Split('|');v.Columns.Add(a[0],int.Parse(a[1]));}
            return v;
        }
        static void Sync(ComboBox c,string[] items,string preferred=null){
            if(c.DroppedDown || c.Items.Cast<object>().Select(o=>o.ToString()).SequenceEqual(items))return;
            string was=preferred??c.Text;
            c.BeginUpdate();c.Items.Clear();c.Items.AddRange(items);
            c.SelectedIndex=items.Length==0?-1:Math.Max(0,Array.IndexOf(items,was));c.EndUpdate();
        }
        static string SizeText(long x){
            int unit=0;double n=x;
            while(n>=1024&&unit<4){unit++;n/=1024;}
            return n.ToString(unit==0?"0":"0.#")+" "+new[]{"B","KiB","MiB","GiB","TiB"}[unit];
        }
        static void Rows(ListView v,ListViewItem[] rows){
            string key=v.SelectedItems.Count>0?v.SelectedItems[0].Name:null;
            bool same=rows.Length==v.Items.Count;
            for(int i=0;same&&i<rows.Length;i++) same=rows[i].Name==v.Items[i].Name;
            v.BeginUpdate();
            if(!same){v.Items.Clear();v.Items.AddRange(rows);}
            else for(int i=0;i<rows.Length;i++){
                for(int j=0;j<rows[i].SubItems.Count;j++)if(v.Items[i].SubItems[j].Text!=rows[i].SubItems[j].Text)
                     v.Items[i].SubItems[j].Text=rows[i].SubItems[j].Text;
            }
            if(!same && key!=null && v.Items.ContainsKey(key)) v.Items[key].Selected=true;
            v.EndUpdate();
        }
        Form Dialog(string name,int w,int h){
            var d=new Form{Text=name,ClientSize=new Size(w,h),Font=Face(14),ForeColor=Ink,Icon=Icon,BackColor=Color.White,AutoScaleMode=AutoScaleMode.None,
              ShowInTaskbar=false,StartPosition=FormStartPosition.CenterParent,MaximizeBox=false,MinimizeBox=false,FormBorderStyle=FormBorderStyle.FixedDialog};
            d.Load+=(s,e)=>SizeDialog(d,w,h);
            return d;
        }
        bool Ask(string text){return MessageBox.Show(this,text,"Norain",MessageBoxButtons.OKCancel,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)==DialogResult.OK;}
        void ShowText(string titleText,string text){
            using(var d=Dialog(titleText,570,295)){
                var t=Input(d,22,20,526,193,true);t.ReadOnly=true;t.BackColor=Pale;t.Text=text.Replace("\r\n","\n").Replace("\n","\r\n");
                t.Select(0,0);
                Btn(d,"复制",336,236,100,()=>Clipboard.SetText(text));
                Btn(d,"关闭",448,236,100,()=>d.Close(),true);d.ShowDialog(this);
            }
        }
        void Note(string s,bool error=false){
            message.ForeColor=error?Red:Accent;message.Text=s;clearAt=DateTime.Now.AddSeconds(7);
        }
        async void Act(object request,Action<Reply> done=null){
            if(busy){Note("请等待当前操作完成");return;}
            busy=true;WaitFor(Operation(request));
            try{
                var r=await host.Request(request);
                if(closing)return;
                if(done!=null)done(r);
                else Note("操作已完成");
            }catch(Exception e){
                if(!closing&&host.CleanShutdown)Quit();
                else if(!closing)MessageBox.Show(this,e.Message,"Norain",MessageBoxButtons.OK,MessageBoxIcon.Warning);
            }finally{busy=false;if(!closing)WaitFor(null);}
            if(!closing)await RefreshState();
        }
        void Tab(int n){
            title.Text=tabs[n];
            for(int i=0;i<tabs.Length;i++){
                pages[i].Visible=n==i;
                nav[i].ForeColor=n==i?Mint:Color.FromArgb(199,222,219);
                nav[i].BackColor=n==i?Color.FromArgb(32,80,82):Navy;
            }
        }
        public Shell(Host h){
            host=h;Text="Norain  ·  "+host.NetworkLabel;Name="Norain";Font=Face(14);AutoScaleMode=AutoScaleMode.None;
            StartPosition=FormStartPosition.CenterScreen;BackColor=Color.FromArgb(244,248,247);
            ClientSize=new Size(1120,740);
            Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            rail=Add(this,new Panel{BackColor=Navy},0,0,204,740);
            Add(rail,new PictureBox{Image=Icon.ToBitmap(),SizeMode=PictureBoxSizeMode.Zoom},24,32,35,35);
            Txt(rail,"Norain",69,25,130,46,26,true,Color.White);
            AddNetworkSwitcher();
            for(int i=0;i<tabs.Length;i++){
                int j=i;
                var b=nav[i]=Btn(rail,"          "+tabs[i],14,138+i*57,176,()=>Tab(j),false,48);
                b.TextAlign=ContentAlignment.MiddleLeft;b.Font=Face(15,true);b.FlatAppearance.MouseOverBackColor=Color.FromArgb(38,85,89);
                b.Paint+=(s,e)=>{using(var f=new Font("Segoe MDL2 Assets",Px(18),GraphicsUnit.Pixel))
                    TextRenderer.DrawText(e.Graphics,icons[j],f,new Point(Px(13),Px(14)),b.ForeColor);};
                var p=pages[i]=Add(this,new Panel{AutoScroll=true},232,94,860,590);
                p.Anchor=Wide|AnchorStyles.Bottom;
            }
            SettingsPage();login=Add(startSettings,new CheckBox{Text="登录时自动启动",ForeColor=Ink,Enabled=false,AutoCheck=false,Cursor=Cursors.Hand},22,52,360,36);
            login.Anchor=AnchorStyles.Left|AnchorStyles.Bottom;
            if(!host.IsPrimary)login.Text="登录自启动仅在主网络设置";
            login.Click+=(s,e)=>Act(new{Action="startup",Name=login.Checked?"off":"on"},r=>{
                login.Checked=r.Message=="on";Note(login.Checked?"登录自启动已开启，下次登录时以普通用户启动":"已关闭自启动");
            });
            health=Txt(rail,"正在启动",25,646,160,29,14,true,Mint);
            health.Anchor=AnchorStyles.Left|AnchorStyles.Bottom;
            Txt(rail,Program.Version,25,676,165,26,12,false,Color.FromArgb(159,191,192)).Anchor=health.Anchor;
            title=Txt(this,tabs[0],232,20,285,56,26,true);
            chip=Txt(this,"连接中",738,28,350,40,14,true,Accent);chip.TextAlign=ContentAlignment.MiddleRight;chip.Anchor=RightTop;
            message=Txt(this,"",232,692,858,32,13,false,Muted);message.Anchor=AnchorStyles.Bottom|AnchorStyles.Left|AnchorStyles.Right;
            waiting=Add(this,new ProgressBar{Style=ProgressBarStyle.Marquee,MarqueeAnimationSpeed=22,Visible=false,AccessibleName="当前操作进行中"},232,685,858,5);
            NetworkPage();ProxyPage();FilesPage();Tab(0);
            SetUpTray();
            timer.Tick+=async(s,e)=>await RefreshState();
            Shown+=async(s,e)=>{
                try{
                    if(Program.Restore=="tray")Hide();
                    WaitFor("正在启动本地核心…");var view=await host.Start();if(closing)return;
                    networkSwitcher.Enabled=true;
                    ShowCoreVersion(view);
                    LoadTrayExit();
                    if(view.DesktopReconnect)RefreshPreference();
                    else retryStatus.Text="当前核心未声明支持重连设置。请升级核心后再使用这些选项。";
                    for(int i=0;i<tabs.Length;i++){tabs[i]=view.Pages[i];nav[i].Text="          "+tabs[i];}
                    for(int i=0;i<mode.Items.Count;i++)mode.Items[i]=view.Modes[i];
#if UITEST
                    // Isolated UI tests never inspect or change HKCU.
                    login.Enabled=false;
#else
                    if(host.IsPrimary)try{login.Checked=(await host.Request(new{Action="startup",Name="status"})).Message=="on";login.Enabled=true;}
                    catch(Exception err){Note(err.Message,true);}
#endif
                    WaitFor(null);await RefreshState();if(closing)return;timer.Start();
#if UITEST
                    await CapturePages();
#else
                    EnableReleaseChecks();
#endif
                }catch(Exception ex){if(!closing){if(!host.CleanShutdown)Program.StartupFailure(ex.Message);Quit();}}
            };
        }
        async Task RefreshState(){
            if(refreshing||closing)return;
            refreshing=true;
            try{
                var result=await host.Request(new{Action="state"});
                if(closing)return;
                state=result.State;
                if(state!=null)state.Normalize();
                health.Text=state==null?"●   等待入网":"●   节点运行中";
                chip.Text=state==null?"尚未加入网络":state.Badge;
                UpdateNetwork();UpdateProxy();UpdateFiles();UpdateTray();UpdateStartup();
                waiting.Visible=busy||(state!=null&&state.ProxyPending);
#if !UITEST
                if(!busy&&!prompted&&!host.Attach&&!host.Resumed&&!host.SkipAutoTun&&!Program.Recovering&&state!=null&&state.RequestTunnel&&!state.System){
                    prompted=true;
                    if(CanStartTun()){RequestTun=true;Close();return;}
                }
#endif
                if(clearAt<DateTime.Now){
                    message.ForeColor=Red;
                    message.Text=state!=null&&!string.IsNullOrEmpty(state.ProxyPreferenceError)?"代理设置异常，请在“网络代理”中查看原因。":state==null?"":state.StartupStatus??"";
                }
            }catch(Exception ex){if(!closing){health.Text="●   已断开";Note(ex.Message,true);if(host.Ended){
                if(state==null&&!host.CleanShutdown)Program.StartupFailure(ex.Message);
                Quit();
            }}}
            finally{refreshing=false;}
        }
    }
}
