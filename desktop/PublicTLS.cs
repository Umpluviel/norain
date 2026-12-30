using System;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace Norain {
    // Only the status crosses the presentation bridge. Account and certificate
    // private keys stay with the core, including while a renewal is in flight.
    public sealed class TLSStatus {
        public string Host,Bind,Directory,Challenge,LastError,LastResult;
        public string NotAfter,LastAttempt,NextRenewal;
        public int Port,HTTPS,DaysLeft;
        public bool Managed,Renewing,Active;
    }

    sealed partial class Shell {
        Action<TLSStatus> onTLSChange;

        static string LocalTLSDate(string date){
            DateTimeOffset parsed;
            return DateTimeOffset.TryParse(date,CultureInfo.InvariantCulture,DateTimeStyles.None,out parsed)&&parsed.Year>1
                ? parsed.ToLocalTime().ToString("yyyy-MM-dd HH:mm") : "暂无";
        }
        static string CertificateLifetime(TLSStatus s){
            DateTimeOffset expiry;
            if(!DateTimeOffset.TryParse(s.NotAfter,CultureInfo.InvariantCulture,DateTimeStyles.None,out expiry)||expiry.Year<=1)
                return "等待证书";
            var date=expiry.ToLocalTime().ToString("yyyy-MM-dd HH:mm");
            return expiry<=DateTimeOffset.UtcNow||s.DaysLeft<0?date+" 已过期":
                date+" 到期，"+(s.DaysLeft==0?"剩余不足 1 天":"剩余 "+s.DaysLeft+" 天");
        }
        static string CertificateDetails(TLSStatus s){
            if(s==null)return "当前核心未提供证书信息。请升级核心后再管理自动签发和续签。";
            if(string.IsNullOrWhiteSpace(s.Host)&&string.IsNullOrEmpty(s.LastError)&&!s.Renewing)
                return "尚未配置公网入口。可用下方表单申请证书，或选择手动配置导入已有证书。";
            string details=(s.Active?"运行中":"未启用")+"    "+s.Host+"    ·    "+CertificateLifetime(s);
            if(s.Managed||s.Renewing||!string.IsNullOrEmpty(s.LastResult)||!string.IsNullOrEmpty(s.LastError))
                details+="\r\n最近申请  "+LocalTLSDate(s.LastAttempt)+"    ·    "+(s.Renewing?"正在处理":s.LastResult??"")+
                    "    ·    计划续签  "+LocalTLSDate(s.NextRenewal);
            else details+="\r\n手动证书，请在到期前替换证书和私钥。";
            if(!string.IsNullOrWhiteSpace(s.LastError))details+="\r\n"+s.LastError;
            return details;
        }
        void UpdateTLSStatus(Snapshot snapshot){
            var status=snapshot==null?null:snapshot.TLS;
            bool failed=status!=null&&!string.IsNullOrWhiteSpace(status.LastError);
            tlsSummary.ForeColor=failed?Red:Muted;
            tlsSummary.Text=snapshot==null?"":status==null?"当前核心不支持证书状态查询":
                failed?"证书申请未完成，点击“公网 TLS 与证书”查看详情":
                status.Renewing?"正在申请证书，完成后自动更新入口":
                string.IsNullOrWhiteSpace(status.Host)?"公网入口未启用":
                (status.Managed?"自动续签":"手动证书")+"   ·   "+(status.Active?"运行中":"已暂停")+"\n"+CertificateLifetime(status);
            if(onTLSChange!=null)onTLSChange(status);
        }

        static bool ConfirmTLS(Form d,string message){
            return MessageBox.Show(d,message,"Norain · 公网入口",MessageBoxButtons.OKCancel,
                MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)==DialogResult.OK;
        }
        bool ConfirmPublicChange(Form d,PublicConfig next){
            if(state==null||state.Public==null||state.Labels==null||state.Labels.Length==0)return true;
            var live=state.Public;
            if(live.Host==next.Host&&live.Bind==next.Bind&&live.Port==next.Port&&live.HTTPS==next.HTTPS&&
               live.Cert==next.Cert&&live.Key==next.Key)return true;
            return ConfirmTLS(d,"改变公网入口可能使已有的 "+state.Labels.Length+" 个订阅失效。确认继续？");
        }
        void PublicSettings(){
            if(busy||closing||state==null)return;
            using(var dialog=PublicTLSDialog()){
                var result=dialog.ShowDialog(this);
                if(result==DialogResult.Retry)ManualPublicSettings();
            }
        }

        Form PublicTLSDialog(){
            var d=Dialog("Norain  ·  公网 TLS 与证书",718,618);
            Txt(d,"公网 TLS 与证书",24,14,330,36,21,true);
            Btn(d,"手动配置",464,16,110,()=>d.DialogResult=DialogResult.Retry);
            var renew=Btn(d,"立即续签",584,16,110,()=>{
                if(!ConfirmTLS(d,"向原证书机构提交续签申请？重复申请可能触发签发频率限制。"))return;
                d.Close();
                Act(new{Action="tls-renew"},r=>Note("续签请求已提交，可在公网 TLS 与证书中查看进度。"));
            });
            renew.Name="TLSRenew";
            var status=Input(d,24,65,670,80,true);
            status.Name="TLSStatus";status.ReadOnly=true;status.BackColor=Pale;status.Font=Face(13);
            status.AccessibleName="当前证书、有效期和续签结果";
            var existing=state==null?null:state.TLS;
            var cfg=publish??new PublicConfig();
            Txt(d,"自动签发与续签",24,157,250,29,16,true);
            Txt(d,"域名留空时，使用公网 IP 对应的 sslip.io 域名。",288,157,406,29,13,false,Muted);
            Txt(d,"监听 IP（本机物理网卡）",24,192,252);
            Txt(d,"域名或固定 IP（可选）",306,192,388);
            var bind=Input(d,24,220,264);bind.Name="TLSBind";
            bind.Text=existing!=null&&!string.IsNullOrEmpty(existing.Bind)?existing.Bind:cfg.Bind;
            var name=Input(d,306,220,388);name.Name="TLSHost";
            name.Text=existing!=null&&!string.IsNullOrEmpty(existing.Host)?existing.Host:cfg.Host;
            Txt(d,"公网 IP（有地址映射时填写）",24,260,265);
            Txt(d,"联系邮箱（可选）",306,260,388);
            var ip=Input(d,24,288,264);
            var email=Input(d,306,288,388);
            Txt(d,"验证方式",24,328,264);
            Txt(d,"代理端口",306,328,175);Txt(d,"订阅 HTTPS 端口",509,328,185);
            var challenge=Pick(d,24,356,264);
            challenge.Name="TLSChallenge";
            string[] challenges={"http-01","tls-alpn-01","dns-01"};
            challenge.Items.AddRange(new[]{"HTTP-01   ·   TCP 80","TLS-ALPN-01   ·   TCP 443","DNS-01   ·   TXT 记录"});
            var proxyPort=Input(d,306,356,185);
            var httpsPort=Input(d,509,356,185);
            proxyPort.Text=(existing!=null&&existing.Port>0?existing.Port:cfg.Port>0?cfg.Port:1443).ToString();
            httpsPort.Text=(existing!=null&&existing.HTTPS>0?existing.HTTPS:cfg.HTTPS>0?cfg.HTTPS:8443).ToString();
            Txt(d,"DNS 验证程序",24,401,125);
            var hook=Input(d,151,400,441);hook.Name="TLSDNSHook";
            var browse=Btn(d,"浏览…",602,399,92,()=>{
                using(var f=new OpenFileDialog{Title="选择受信任的 DNS 验证程序",Filter="可执行文件|*.exe",RestoreDirectory=true})
                    if(f.ShowDialog(d)==DialogResult.OK)hook.Text=f.FileName;
            },false,33);
            Txt(d,"ACME 目录",24,444,125);
            var directory=Input(d,151,443,543);
            directory.Text=existing==null?"":existing.Directory??"";
            var hint=Txt(d,"",24,479,670,41,13,false,Muted);
            var consent=Add(d,new CheckBox{Text="我同意所选证书机构的服务条款，并授权提交申请、启用公网入口和自动续签",Font=Face(14)},24,522,670,30);
            consent.Name="TLSConsent";
            Txt(d,"ACME 目录留空使用 Let's Encrypt。",24,564,348,36,13,false,Muted);
            Btn(d,"取消",438,564,94,()=>d.Close());
            var issue=Btn(d,"签发并启用",542,564,152,()=>{
                int service,subscription;
                if(!int.TryParse(proxyPort.Text,out service)||!int.TryParse(httpsPort.Text,out subscription)||
                  Math.Min(service,subscription)<1||Math.Max(service,subscription)>65535||service==subscription){
                    MessageBox.Show(d,"请填写两个不同的端口号，范围为 1 至 65535。");return;
                }
                var tls=new{Host=name.Text.Trim(),Bind=bind.Text.Trim(),PublicIP=ip.Text.Trim(),Email=email.Text.Trim(),
                    Directory=directory.Text.Trim(),Challenge=challenges[challenge.SelectedIndex],
                    DNSHook=hook.Enabled?hook.Text.Trim():"",Port=service,HTTPS=subscription,AgreeTOS=consent.Checked};
                if(!tls.AgreeTOS||tls.Bind=="")return;
                string domain=tls.Host==""?"根据 "+(tls.PublicIP==""?tls.Bind:tls.PublicIP)+" 生成的 sslip.io 域名":tls.Host;
                string confirm="确认向 "+(tls.Directory==""?"Let's Encrypt":tls.Directory)+" 申请 "+domain+" 的证书？"+
                    "\n签发成功后将启用 "+tls.Bind+" 上的代理端口 "+service+" 和订阅端口 "+subscription+"。"+
                    "\n现有订阅可能需要重签。";
                if(tls.DNSHook!="")confirm+="\n签发和续签时会以本机核心权限运行该程序，请确认来源可信。\n"+tls.DNSHook;
                if(!ConfirmTLS(d,confirm))return;
                d.Close();
                Act(new{Action="tls-issue",TLS=tls},r=>Note("已提交证书申请，点击“公网 TLS 与证书”可查看进度。"));
            },true);
            issue.Name="TLSIssue";
            Action<TLSStatus> refresh=s=>{
                if(d.IsDisposed)return;
                var details=CertificateDetails(s);
                if(status.Text!=details){status.Text=details;status.Select(0,0);}
                status.ForeColor=s!=null&&!string.IsNullOrWhiteSpace(s.LastError)?Red:Ink;
                renew.Enabled=s!=null&&s.Managed&&!s.Renewing&&!busy;
                issue.Enabled=s!=null&&!s.Renewing&&!busy&&consent.Checked&&bind.Text.Trim()!=""&&
                    (!hook.Enabled||(name.Text.Trim()!=""&&hook.Text.Trim()!=""));
            };
            Action update=()=>refresh(state==null?null:state.TLS);
            challenge.SelectedIndexChanged+=(s,e)=>{
                bool dns=challenge.SelectedIndex==2;
                hook.Enabled=browse.Enabled=dns;
                hint.Text=dns?"请使用自己可管理的域名。指定可信 .exe 在签发和续签时自动设置、清理 TXT 记录。":
                    "请将域名指向公网 IP，并确保外部可访问本机 TCP "+(challenge.SelectedIndex==0?"80":"443")+" 端口。固定 IP 证书需要签发机构支持。";
                update();
            };
            challenge.SelectedIndex=Math.Max(0,Array.IndexOf(challenges,existing==null?null:existing.Challenge));
            consent.CheckedChanged+=(s,e)=>update();
            foreach(var field in new[]{bind,name,hook,ip,email,directory,proxyPort,httpsPort})
                field.TextChanged+=(s,e)=>{consent.Checked=false;update();};
            challenge.SelectedIndexChanged+=(s,e)=>consent.Checked=false;
            d.Shown+=(s,e)=>{onTLSChange=refresh;update();};
            d.FormClosed+=(s,e)=>{if(onTLSChange==refresh)onTLSChange=null;};
            return d;
        }

        void Tickets(){
            if(state==null||busy||closing)return;
            using(var d=SubscriptionDialog(state.Labels))d.ShowDialog(this);
        }
        Form SubscriptionDialog(string[] labels){
            var d=Dialog("Norain  ·  公网订阅与授权",627,359);
            Txt(d,"新的订阅授权",24,16,550,30,17,true);
            var name=Input(d,24,55,397);
            Btn(d,"生成专属链接",436,52,167,()=>{
                var label=name.Text.Trim();
                if(label==""){MessageBox.Show(d,"请填写新授权名称。");return;}
                if(labels.Contains(label)){MessageBox.Show(d,"此名称已经使用。需要替换旧链接时，请选择重签。");return;}
                d.Close();
                Act(new{Action="issue",Label=label},r=>ShowText("订阅地址含凭据，请仅提供给授权用户",r.Message));
            },true);
            Txt(d,"现有授权",24,110,550,30,17,true);
            var list=Pick(d,24,150,579);Sync(list,labels);
            var exportPublic=Btn(d,"导出完整配置",24,199,184,()=>{
                var label=list.Text;
                if(label=="")return;
                d.Close();
                ExportProfile(label);
            },true);
            exportPublic.Name="TLSExport";
            var reissue=Btn(d,"重签并替换链接",221,199,184,()=>{
                var label=list.Text;
                if(label==""||!ConfirmTLS(d,"重签 "+label+" 后，旧链接和旧凭据将无法用于下载和建立新连接。确认继续？"))return;
                d.Close();
                Act(new{Action="reissue",Label=label},r=>ShowText("新订阅地址含凭据，请仅提供给授权用户",r.Message));
            });
            reissue.Name="TLSReissue";
            var revoke=Btn(d,"撤销授权",419,199,184,()=>{
                var label=list.Text;
                if(label==""||!ConfirmTLS(d,"撤销 "+label+" 的订阅和新连接权限？"))return;
                d.Close();
                Act(new{Action="revoke",Label=label});
            });
            revoke.ForeColor=Red;
            exportPublic.Enabled=reissue.Enabled=labels.Length>0&&state!=null&&state.TLS!=null;
            revoke.Enabled=labels.Length>0;
            Txt(d,"将订阅地址填入 Clash 或 Mihomo，或导出同一份配置文件。两者均含访问凭据，请勿公开。",24,245,579,49,13,false,Muted);
            Btn(d,"关闭",491,304,112,()=>d.Close());
            return d;
        }
        void ExportProfile(string label){
            var peer=ExitID;
            using(var d=new SaveFileDialog{Title="保存到仅本人可访问的新文件",FileName=label==null?"norain-mesh.yaml":"norain-public.yaml",
                    Filter="Clash / Mihomo 配置|*.yaml",RestoreDirectory=true,OverwritePrompt=false}){
                if(d.ShowDialog(this)!=DialogResult.OK)return;
                var dest=d.FileName;
                if(File.Exists(dest)){MessageBox.Show(this,"文件已存在，请另选文件名，避免覆盖原配置。");return;}
                Act(new{Action="export",Peer=label==null?peer:"",Label=label??""},r=>{
                    if(string.IsNullOrEmpty(r.Message))throw new InvalidDataException("未收到有效的订阅配置。");
                    var data=new System.Text.UTF8Encoding(false).GetBytes(r.Message);
                    using(var f=new FileStream(dest,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                        f.Write(data,0,data.Length);
                    Note("已导出到 "+dest+"，请妥善保管凭据。");
                });
            }
        }
    }
}
