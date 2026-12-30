using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace Norain {
    sealed class AppProxyStatus {
        public bool Configured,Running,Ready,Startup;
        public int Port;
        public string Address,Exit,ExitID,Error,User,Password;
    }

    public sealed partial class Host {
        internal async Task<AppProxyStatus> AppProxyCommand(params string[] args){
            var output=await RunEmbeddedCLI(new[]{"-dir",Folder,"proxy","app"}.Concat(args).Concat(new[]{"-json"}));
            var status=new JavaScriptSerializer().Deserialize<AppProxyStatus>(output);
            if(status==null)throw new InvalidDataException("未收到按应用代理状态。请检查节点版本。");
            return status;
        }
    }

    sealed partial class Shell {
        Button appProxyButton;
        async void ManageAppProxy(){
            if(busy||closing||state==null)return;
            busy=true;
            try{using(var d=AppProxyDialog())d.ShowDialog(this);}
            finally{busy=false;}
            if(!closing)await RefreshState();
        }
        Form AppProxyDialog(){return new AppProxyPanel(this).dialog;}

        sealed class AppProxyPanel {
            readonly Shell shell;
            internal readonly Form dialog;
            readonly Label status,detail,endpoint;
            readonly ComboBox exits;
            readonly TextBox port;
            readonly CheckBox startup;
            readonly Button refresh,start,stop,revoke,credentials,save;
            AppProxyStatus current;
            bool waiting;
            internal AppProxyPanel(Shell owner){
                shell=owner;
                dialog=owner.Dialog("Norain  ·  按应用代理",652,482);
                Txt(dialog,"按应用代理",24,14,212,40,23,true);
                status=Txt(dialog,"正在读取…",256,18,255,32,15,true,Accent);
                status.Name="AppStatus";status.TextAlign=ContentAlignment.MiddleRight;
                refresh=Btn(dialog,"刷新",526,16,102,async()=>await Run("status"),false,34);
                Txt(dialog,"当前网络    "+owner.host.NetworkLabel,25,55,600,27,14,true);
                Txt(dialog,"在应用中选择 SOCKS5（TCP）或 HTTP CONNECT，填写下方地址与凭据。\n其他网络可使用不同端口。无需开启网卡，系统代理设置保持不变。",25,86,604,49,14,false,Muted);
                endpoint=Txt(dialog,"尚未监听",24,143,422,40,17,true,Accent);
                endpoint.Name="AppEndpoint";
                credentials=Btn(dialog,"查看凭据",486,145,142,async()=>await Run("credentials"));
                credentials.Name="AppCredentials";
                Txt(dialog,"本网络的授权出口",24,199,362,28);
                Txt(dialog,"本机端口（0 自动选择）",428,199,200,28);
                exits=Pick(dialog,24,230,389);exits.Name="AppExit";
                port=Input(dialog,428,230,200);port.Name="AppPort";port.Text="0";
                startup=Add(dialog,new CheckBox{Text="本网络启动时自动运行按应用代理",Font=Face(14),ForeColor=Ink},24,278,437,34);
                startup.Name="AppStartup";
                save=Btn(dialog,"保存启动偏好",486,277,142,async()=>await Run("startup",startup.Checked?"on":"off"));
                save.Name="AppSave";
                detail=Txt(dialog,"",25,322,603,66,14,false,Muted);detail.Name="AppDetail";
                revoke=Btn(dialog,"撤销凭据",24,412,118,Revoke);
                revoke.Name="AppRevoke";revoke.ForeColor=Red;
                stop=Btn(dialog,"停止代理",252,412,113,async()=>await Run("stop"));
                stop.Name="AppStop";
                start=Btn(dialog,"启动代理",378,412,131,Start,true);
                start.Name="AppStart";
                Btn(dialog,"关闭",522,412,106,()=>dialog.Close());
                startup.CheckedChanged+=(s,e)=>UpdateActions();
                exits.SelectedIndexChanged+=(s,e)=>UpdateActions();
                dialog.Shown+=async(s,e)=>await Run("status");
                dialog.FormClosing+=(s,e)=>{if(waiting&&!shell.closing&&e.CloseReason==CloseReason.UserClosing)e.Cancel=true;};
                UpdateActions();
            }
            void UpdateActions(){
                bool loaded=!waiting&&current!=null,configured=loaded&&current.Configured;
                bool damaged=loaded&&!configured&&!string.IsNullOrEmpty(current.Error);
                bool editable=loaded&&!current.Running&&!damaged;
                var selected=exits.SelectedItem as ExitNode;
                refresh.Enabled=!waiting;
                port.Enabled=exits.Enabled=editable;
                startup.Enabled=loaded&&!damaged&&(configured||selected!=null);
                start.Enabled=editable&&selected!=null&&selected.State=="ready";
                save.Enabled=configured&&current.Startup!=startup.Checked;
                stop.Enabled=loaded&&current.Running;
                credentials.Enabled=configured;
                revoke.Enabled=configured||damaged;
            }
            async void Start(){
                var selected=exits.SelectedItem as ExitNode;
                if(selected==null||waiting)return;
                ushort n;
                if(!ushort.TryParse(port.Text.Trim(),NumberStyles.None,CultureInfo.InvariantCulture,out n)){
                    Detail("请输入 0 到 65535 的端口号。输入 0 会优先沿用该出口的原端口。",true);
                    port.Focus();return;
                }
                if(current.Configured&&current.ExitID!=selected.ID&&
                   MessageBox.Show(dialog,"切换出口后会更新本网络的代理凭据。请同步修改应用设置，确认继续？","切换出口",
                     MessageBoxButtons.OKCancel,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.OK)return;
                var args=new List<string>{"start","-exit",selected.ID,"-port",n.ToString(CultureInfo.InvariantCulture)};
                if(startup.Checked)args.Add("-startup");
                await Run(args.ToArray());
            }
            async void Revoke(){
                if(MessageBox.Show(dialog,"将停止本网络的按应用代理并删除本机凭据。使用这些凭据的应用将断开，其他网络保持运行。确认撤销？",
                    "撤销按应用代理凭据",MessageBoxButtons.OKCancel,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)==DialogResult.OK)
                    await Run("revoke");
            }
            void Detail(string text,bool error=false){
                detail.Text=text;detail.ForeColor=error?Red:Muted;
            }
            void Display(AppProxyStatus info){
                current=info;
                status.Text=!info.Configured?(string.IsNullOrEmpty(info.Error)?"未配置":"配置异常"):!info.Running?"已停止":info.Ready?"运行中":"等待出口";
                status.ForeColor=info.Running&&info.Ready?Accent:Muted;
                endpoint.Text=info.Configured?info.Address+"    ·    "+info.Exit:"仅限本机    127.0.0.1";
                port.Text=info.Port.ToString(CultureInfo.InvariantCulture);
                startup.Checked=info.Startup;
                var nodes=shell.state==null?new ExitNode[0]:shell.state.Exits;
                exits.BeginUpdate();
                exits.Items.Clear();
                exits.Items.AddRange(nodes);
                exits.SelectedIndex=info.Configured?Array.FindIndex(nodes,x=>x.ID==info.ExitID):
                    Array.FindIndex(nodes,x=>x.State=="ready");
                exits.EndUpdate();
                if(!string.IsNullOrEmpty(info.Error))Detail(info.Error+(info.Configured?"":"。可先撤销本机凭据，再重新启动。"),true);
                else if(info.Running)Detail("停止代理会断开本网络的应用连接，并取消随节点启动。要更换端口或出口，请先停止代理。");
                else if(exits.SelectedIndex<0)Detail(info.Configured?
                    "已保存的出口当前不可用。请检查成员授权，或选择其他在线出口。":
                    "本网络暂无可用出口。请让其他成员提供出口并授权本机，然后点击刷新。");
                else Detail("启动代理时会一起保存启动偏好。选择自动端口时，同一出口优先沿用原端口。");
            }
            async Task Run(params string[] args){
                if(waiting)return;
                waiting=true;UpdateActions();Detail("正在读取本网络的代理状态…");
                try{
                    if(args[0]=="status")await shell.RefreshState();
                    if(dialog.IsDisposed||shell.closing)return;
                    var info=await shell.host.AppProxyCommand(args);
                    if(dialog.IsDisposed||shell.closing)return;
                    if(args[0]=="credentials"){
                        if(string.IsNullOrEmpty(info.User)||string.IsNullOrEmpty(info.Password))
                            throw new InvalidDataException("本机尚未保存代理凭据。");
                        try{shell.ShowAppCredentials(dialog,info);}
                        finally{info.User=info.Password=null;}
                    }
                    Display(info);
                }catch(Exception e){
                    if(dialog.IsDisposed)return;
                    if(args[0]=="status"){
                        current=null;status.Text="状态不可用";status.ForeColor=Red;endpoint.Text="";
                    }
                    Detail(e.Message,true);
                }finally{waiting=false;if(!dialog.IsDisposed)UpdateActions();}
            }
        }

        void ShowAppCredentials(Form parent,AppProxyStatus info){
            using(var d=Dialog("Norain  ·  本机代理凭据",582,315)){
                Txt(d,host.NetworkLabel+"    ·    "+info.Address,22,14,538,38,17,true);
                Txt(d,"用户名",22,65,85,31);Txt(d,"密码",22,111,85,31);
                var user=Input(d,110,65,450);user.ReadOnly=true;user.Text=info.User;
                var password=Input(d,110,111,450);password.ReadOnly=true;
                password.UseSystemPasswordChar=true;password.Text=info.Password;
                var reveal=Add(d,new CheckBox{Text="显示密码",Font=Face(14),ForeColor=Ink},110,151,290,32);
                reveal.CheckedChanged+=(s,e)=>password.UseSystemPasswordChar=!reveal.Checked;
                Txt(d,"仅供本机应用使用，请勿分享。撤销后旧凭据失效，需重新配置应用。",22,191,538,48,14,false,Muted);
                Btn(d,"关闭",448,253,112,()=>d.Close(),true);
                d.ShowDialog(parent);
                password.Clear();user.Clear();
            }
        }
    }
}
