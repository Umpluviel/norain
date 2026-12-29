using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace Norain {
    sealed partial class Shell {
        ComboBox exit,iface,mode,outside;
        TextBox target,nodeName,port;
        Label prediction,stats,tunInfo,reg;
        CheckedListBox allowed;
        CheckBox pauseSystem,wholeNetwork;
        string savedTun="norain3";
        void EditTunName(){
            using(var dialog=Dialog("虚拟网卡名称",490,214)){
                Txt(dialog,"虚拟网卡名称",22,16,438,27,16,true);
                var field=Input(dialog,22,53,446);field.MaxLength=32;field.Text=savedTun;
                Txt(dialog,"保存后下次启动网卡时生效。命令行 -tun-name 优先。",22,91,446,43,13,false,Muted);
                Btn(dialog,"恢复默认",22,153,104,()=>field.Text="norain3");
                Btn(dialog,"取消",254,153,100,()=>dialog.Close());
                Btn(dialog,"保存",368,153,100,()=>{
                    var name=field.Text.Trim();
                    if(!System.Text.RegularExpressions.Regex.IsMatch(name,@"^[\p{L}\p{Nd}_][\p{L}\p{Nd}_ -]{0,31}$")){
                        MessageBox.Show(dialog,"请输入 1 至 32 个字符，以文字、数字或下划线开头，可含短横线和空格。");return;
                    }
                    if((state==null||!state.System||!string.Equals(name,state.TunName,StringComparison.OrdinalIgnoreCase))
                      &&System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces().Any(n=>string.Equals(n.Name,name,StringComparison.OrdinalIgnoreCase))){
                        MessageBox.Show(dialog,"已有网卡使用这个名称。");return;
                    }
                    try{
                        Directory.CreateDirectory(host.Folder);
                        File.WriteAllText(Path.Combine(host.Folder,"tun-name.txt"),name,new System.Text.UTF8Encoding(false));
                        savedTun=name;dialog.Close();Note("网卡名已保存，下次启用网卡时生效。");
                    }catch(Exception err){MessageBox.Show(dialog,err.Message);}
                },true);
                dialog.ShowDialog(this);
            }
        }
        Button enable,stop,offer,withdraw,export,settings,tickets,tune;
        string configKey, exitKey;
        readonly string[] ruleSets={"","","","","",""};
        string rules {get{return ruleSets[mode.SelectedIndex];}set{ruleSets[mode.SelectedIndex]=value;}}
        string RulesPath {get{return Path.Combine(host.Folder,"enhanced-rules.txt");}}
        PublicConfig publish=new PublicConfig();
        readonly string[] modes={"auto","enhanced","global","include","exclude","custom"};
        string Mode {get{return modes[mode.SelectedIndex];}}
        string ExitID {get{var m=exit.SelectedItem as ExitNode;return m==null?"":m.ID;}}
        void ProxyPage(){
            var p=pages[1];var use=Box(p,0,0,456,567,"使用出口");
            use.Controls[0].Width=210;
            Btn(use,"虚拟网卡名称",297,13,135,EditTunName,false,34);
            var savedPath=Path.Combine(host.Folder,"tun-name.txt");
            if(File.Exists(savedPath))savedTun=File.ReadAllText(savedPath).Trim();
            tunInfo=Txt(use,"请先创建或加入网络，可离线预览自动分流。",23,50,411,45,13,false,Muted);
            Txt(use,"已授权节点",22,103,195);
            Btn(use,"测速",329,97,103,MeasureExits,false,30);
            exit=Pick(use,22,133,410);
            Txt(use,"物理网卡",22,179,140);
            Txt(use,"分流模式",182,179,240);
            iface=Pick(use,22,208,148);mode=Pick(use,182,208,250);
            mode.Items.AddRange(new[]{"自动分流","增强自动分流","全局代理","指定代理，其余直连","指定直连，其余代理","自定义规则"});
            if(File.Exists(RulesPath))ruleSets[1]=File.ReadAllText(RulesPath);
            mode.SelectedIndex=File.Exists(RulesPath)?1:0;
            var hint=Txt(use,"",22,244,410,60,13,false,Muted);
            target=Input(use,22,311,278);target.Text="www.baidu.com";
            var check=Btn(use,"预览分流",308,308,124,Preview);
            exit.SelectedIndexChanged+=(s,e)=>{
                if(enable!=null)enable.Enabled=state!=null&&state.System&&state.Mode==""&&ExitID!="";
            };
            prediction=Txt(use,"输入域名或 IP，仅本地预判。",22,349,410,37,13,true,Accent);
            target.TextChanged+=(s,e)=>prediction.Text="";
            target.KeyDown+=(s,e)=>{if(e.KeyCode==Keys.Enter){e.SuppressKeyPress=true;Preview();}};
            var configure=Btn(use,"编辑规则",22,386,120,EditRules);
            export=Btn(use,"导出单节点配置",154,386,166,Export);
            pauseSystem=Add(use,new CheckBox{Text="暂停 Windows 手动代理，停止时恢复",Font=Face(13),ForeColor=Ink},22,424,408,27);
            enable=Btn(use,"启用 TUN 代理",22,454,174,()=>Act(new{Action="use",Peer=ExitID,Interface=iface.Text,Mode=Mode,Rules=rules,PauseSystemProxy=pauseSystem.Checked}),true);
            stop=Btn(use,"停止代理",206,454,110,()=>Act(new{Action="stop"}));
            tune=Btn(use,"启用网卡",326,454,106,ToggleTunnel);
            stats=Txt(use,"",22,498,412,58,12,false,Muted);
            Action change=()=>{
                if(mode.SelectedIndex<0)return;
                check.Enabled=target.Enabled=Mode=="auto"||Mode=="enhanced";
                prediction.Text=check.Enabled?"输入域名或 IP，仅本地预判。":"";
                hint.Text=new[]{"国内域名和 IP 直连，其余走出口。Steam 社区走出口，下载与服务直连。","先按顺序匹配直连或代理规则，未命中时自动分流。可随时修改，新连接立即生效。","除必要的本地和组网通信外，默认使用所选出口。","按规则选择出口，未命中时直连。","按规则直连，未命中时走所选出口。","按首条命中生效，末行请写 MATCH,动作。"}[mode.SelectedIndex];
                configure.Enabled=Mode!="global"&&Mode!="auto";
            };
            mode.SelectedIndexChanged+=(s,e)=>change();change();
            var give=Box(p,472,0,378,567,"本机提供出口");
            reg=Txt(give,"尚未注册",216,15,140,30,13,true,Accent);reg.TextAlign=ContentAlignment.MiddleRight;
            Txt(give,"节点名称",22,63,198);Txt(give,"端口",254,63,94);
            nodeName=Input(give,22,92,217);port=Input(give,254,92,100);port.Text="1080";
            Txt(give,"出口网卡",22,135,220);outside=Pick(give,22,165,332);
            wholeNetwork=Add(give,new CheckBox{Text="授权整个网络（含今后入网成员）",Font=Face(14),ForeColor=Ink},22,207,334,30);
            allowed=Add(give,new CheckedListBox{CheckOnClick=true,IntegralHeight=false,Font=Face(15),ForeColor=Ink,BorderStyle=BorderStyle.FixedSingle},22,241,332,113);
            wholeNetwork.CheckedChanged+=(s,e)=>allowed.Enabled=!wholeNetwork.Checked;
            settings=Btn(give,"公网 TLS 设置",22,369,158,PublicSettings);
            tickets=Btn(give,"订阅与授权",193,369,161,Tickets);
            offer=Btn(give,"保存并提供出口",22,454,175,Provide,true);
            withdraw=Btn(give,"注销出口",207,454,147,()=>{if(Ask("确认关闭出口并撤回授权？"))Act(new{Action="withdraw"});});
            Txt(give,"可同时使用和提供出口。成员流量经本机物理网卡转发，公网入口默认关闭。",22,501,333,49,13,false,Muted);
        }
        void MeasureExits(){
            Note("正在通过各授权出口测试 HTTPS 可达性和下载表现…");
            Act(new{Action="measure"},r=>{
                var result=r.State;
                var rows=result.Exits.Select(x=>x.Device+"   "+(x.Reachable>0?x.Reachable+"/2 可达    "+x.LatencyMS+" ms    "+x.KiBps+" KiB/s":"未测通"));
                ShowText("出口测速",string.Join("\r\n",rows)+"\r\n\r\n推荐出口  "+result.SelectedExit+"\r\n"+result.SelectionReason);
            });
        }
        void Preview(){
            var text=target.Text.Trim();
            Act(new{Action="explain",Name=text,Rules=rules},r=>{if(target.Text.Trim()==text)prediction.Text=r.Message;});
        }
        void EditRules(){
            if(Mode=="enhanced"){EditEnhanced();return;}
            using(var d=Dialog("分流规则",630,430)){
                Txt(d,"优先匹配第一条命中规则",22,13,570,36,17,true);
                Txt(d,Mode=="auto"?"可填 DIRECT、REJECT、PROXY（所选出口）或设备名，省略 MATCH。":"可填 DIRECT、REJECT、PROXY 或设备名。仅自定义模式以 MATCH,动作 结尾。",22,52,590,41,13,false,Muted);
                var box=Input(d,22,100,586,197,true);box.Text=rules.Replace("\r\n","\n").Replace("\n","\r\n");
                box.ReadOnly=state!=null&&state.Mode!="";
                Txt(d,"示例    DOMAIN-SUFFIX,example.org,DIRECT      IP-CIDR,192.0.2.0/24,REJECT",22,307,592,33,13,false,Muted);
                Btn(d,"取消",380,367,104,()=>d.Close());
                Btn(d,"应用到表单",494,367,114,()=>{rules=box.Text.Trim();prediction.Text="";d.Close();},true);
                d.ShowDialog(this);
            }
        }
        void Export(){
            using(var d=new SaveFileDialog{FileName="norain-node.yaml",Filter="YAML 配置|*.yaml",RestoreDirectory=true}){
                if(d.ShowDialog(this)!=DialogResult.OK)return;
                var dest=d.FileName;
                Act(new{Action="export",Peer=ExitID},r=>{File.WriteAllText(dest,r.Message);Note("已导出到 "+dest+"，请妥善保管凭据。");});
            }
        }
        void Provide(){
            int n;if(!int.TryParse(port.Text,out n)||n<=0||n>65535){Note("端口应为 1 到 65535",true);return;}
            Act(new{Action="provide",Name=nodeName.Text.Trim(),Port=n,Interface=outside.SelectedIndex>0?outside.Text:"",
                    Allow=wholeNetwork.Checked?new[]{"*"}:allowed.CheckedItems.Cast<string>().ToArray(),Public=publish});
        }
        void PublicSettings(){
            using(var d=Dialog("公网 TLS 设置",575,433)){
                var on=Add(d,new CheckBox{Text="允许独立公网订阅与 TLS 代理",Checked=publish.Host!=""},22,18,525,35);
                string[] names={"公网域名","监听 IP","HTTPS 端口","代理端口","证书链","私钥文件"};
                string[] values={publish.Host,publish.Bind,publish.HTTPS==0?"8443":publish.HTTPS.ToString(),publish.Port==0?"9443":publish.Port.ToString(),publish.Cert,publish.Key};
                var input=new TextBox[6];
                for(int i=0;i<6;i++){
                    int y=68+i*46;int j=i;Txt(d,names[i],22,y,110);input[i]=Input(d,139,y,i>=4?314:410);input[i].Text=values[i];
                    if(i>=4)Btn(d,"浏览…",465,y-2,84,()=>{var f=PickFile("所有文件|*.*");if(f!=null)input[j].Text=f;});
                }
                Txt(d,"保存到表单后，点击“保存并提供出口”生效。",22,361,364,42,13,false,Muted);
                Btn(d,"保存到表单",419,362,130,()=>{
                    if(on.Checked){
                        int a,b;
                        if(!int.TryParse(input[2].Text,out a)||!int.TryParse(input[3].Text,out b)||Math.Min(a,b)<1||Math.Max(a,b)>65535||a==b||input.Any(v=>v.Text.Trim()=="")){
                            MessageBox.Show(d,"请填写全部信息并使用两个不同的有效端口。");return;
                        }
                        publish=new PublicConfig{Host=input[0].Text.Trim(),Bind=input[1].Text.Trim(),HTTPS=a,Port=b,Cert=input[4].Text,Key=input[5].Text};
                    }else publish=new PublicConfig();
                    d.Close();
                },true);
                d.ShowDialog(this);
            }
        }
        void Tickets(){
            using(var d=Dialog("管理外部订阅",480,249)){
                Txt(d,"新授权名称",21,17,400);var name=Input(d,21,49,271);
                Btn(d,"生成专属链接",304,46,150,()=>{
                    var label=name.Text.Trim();if(label=="")return;d.Close();
                    Act(new{Action="issue",Label=label},r=>ShowText("请仅分享给指定用户",r.Message));
                },true);
                Txt(d,"现有授权",21,112,400);var list=Pick(d,21,146,271);Sync(list,state.Labels);
                Btn(d,"撤销",304,142,150,()=>{var label=list.Text;if(label!=""&&Ask("撤销 "+label+" 的订阅？")){d.Close();Act(new{Action="revoke",Label=label});}});
                d.ShowDialog(this);
            }
        }
        void UpdateProxy(){
            var s=state;bool joined=s!=null,active=joined&&s.Mode!="";
            var xs=joined&&s.Exits.Length>0?new[]{new ExitNode{ID="@fastest",Caption="自动择优   ·   测速与故障切换"}}.Concat(s.Exits).ToArray():new ExitNode[0];
            string newKey=string.Join("|",xs.Select(x=>x.ID+x.ToString()));
            if(exitKey!=newKey&&!exit.DroppedDown){
                var id=ExitID;exitKey=newKey;exit.Items.Clear();exit.Items.AddRange(xs);
                if(xs.Length>0)exit.SelectedIndex=Math.Max(0,Array.FindIndex(xs,v=>v.ID==id));
            }
            mode.Enabled=iface.Enabled=exit.Enabled=!active;enable.Enabled=joined&&s.System&&!active&&ExitID!="";
            bool preferenceError=joined&&!string.IsNullOrEmpty(s.ProxyPreferenceError);
            tune.Text=joined&&s.System?"停用网卡":"启用网卡";
            tune.Enabled=!host.Attach&&joined&&!busy;stop.Enabled=active||preferenceError||(joined&&(s.SystemProxyPaused||s.ProxyPending||s.RequestTunnel));offer.Enabled=joined;
            pauseSystem.Enabled=!active;
            if(active)pauseSystem.Checked=s.SystemProxyPaused;
            if(active&&!exit.DroppedDown){
                var chosen=Array.FindIndex(xs,x=>s.AutomaticExit?x.ID=="@fastest":x.Device==s.SelectedExit);
                if(chosen>=0&&exit.SelectedIndex!=chosen)exit.SelectedIndex=chosen;
            }
            withdraw.Enabled=joined&&(s.Port>0||s.RegisteredProvider);export.Enabled=joined&&ExitID!=""&&ExitID!="@fastest";
            tickets.Enabled=joined&&s.Public.Host!="";settings.Enabled=joined;
            tunInfo.Text=!joined?"请先创建或加入网络。可离线预览自动分流。":s.System?"虚拟网卡 "+s.TunName+" 已启用，停止代理后组网保持在线。":"当前为用户态。点击“启用网卡”可启动 "+savedTun+" 虚拟网卡。";
            stats.Text=active?s.ProxyStats:"代理未启用";
            if(active){
                tunInfo.Text=(string.IsNullOrEmpty(s.SelectedExit)?"暂无出口":"当前出口  "+s.SelectedExit)+"   "+s.SelectionReason;
                if(!string.IsNullOrEmpty(s.BypassError))stats.Text="直连路由更新失败  "+s.BypassError;
            }
            stats.ForeColor=preferenceError?Red:Muted;
            if(preferenceError)stats.Text=(active?"代理仍在运行":"代理未启用")+"    ·    代理设置异常\n"+s.ProxyPreferenceError+
                (active&&!string.IsNullOrEmpty(s.BypassError)?"\n"+stats.Text:"");
            reg.Text=joined&&s.Port>0?"已注册  ·  "+s.Port:joined&&s.RegisteredProvider?"已暂停":"尚未注册";
            if(!joined){configKey=null;allowed.Items.Clear();return;}
            Sync(iface,s.Interfaces);Sync(outside,new[]{"系统默认出口"}.Concat(s.Interfaces).ToArray(),s.ExitInterface);
            if(active&&iface.Items.Contains(s.PhysicalInterface))iface.SelectedItem=s.PhysicalInterface;
            if(active){int index=Array.IndexOf(modes,s.Mode);if(index>=0)mode.SelectedIndex=index;rules=s.Rules;}
            string key=s.Version+"|"+s.Port+"|"+s.WholeNetwork+"|"+s.ExitName+"|"+s.ExitInterface+"|"+string.Join(",",s.Allow)+"|"+s.Public.Host+"|"+s.Public.Port;
            if(configKey!=key){
                configKey=key;nodeName.Text=s.ExitName==""?s.Device:s.ExitName;port.Text=s.Port==0?"1080":s.Port.ToString();
                wholeNetwork.Checked=s.WholeNetwork;
                allowed.Items.Clear();foreach(var m in s.Peers)allowed.Items.Add(m.Name,s.Allow.Contains(m.Name));
                publish=s.Public;
            }
        }
    }
}
