using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace Norain {
    sealed class AuthorityMember {
        public string id,name,ip,issuer,expires;
        public string[] scopes;
        public bool active,redelegate;
        internal bool Has(string scope){return active&&scopes!=null&&scopes.Contains(scope);}
    }
    sealed class AuthorityEvent {
        public ulong version;
        public string action,actor,target,expires,at;
        public string[] scopes;
        public bool redelegate;
    }
    sealed class AuthorityRoster {
        public ulong version;
        public bool shared;
        public string owner_id,device_id,state;
        public AuthorityMember[] members;
        public AuthorityEvent[] audit;
        internal AuthorityMember Find(string id){return members.FirstOrDefault(m=>m.id==id);}
        internal bool IsOwner {get{return !shared&&state=="owner"&&device_id==owner_id;}}
        internal bool Current {get{return IsOwner||state=="member";}}
    }
    public sealed partial class Host {
        internal Task<string> AuthorityCommand(params string[] args){
            return RunEmbeddedCLI(new[]{"-dir",Folder,"network"}.Concat(args));
        }
        internal async Task<AuthorityRoster> ReadAuthority(){
            var text=await AuthorityCommand("authority","list","-json");
            var data=new JavaScriptSerializer{MaxJsonLength=16*1024*1024}.Deserialize<AuthorityRoster>(text);
            if(data==null||data.version==0||data.members==null||
               String.IsNullOrEmpty(data.owner_id)||data.owner_id.Length!=64||
               (data.Current&&(!data.shared&&data.Find(data.owner_id)==null||data.Find(data.device_id)==null)))
                throw new InvalidDataException("无法核对当前成员表，请刷新后重试。");
            return data;
        }
    }
    sealed partial class Shell {
        string authorityCoreVersion;
        async void ManageAuthority(){
            if(busy||closing)return;
            busy=true;
            try{
                using(var d=AuthorityDialog())d.ShowDialog(this);
            }finally{busy=false;}
            if(!closing)await RefreshState();
        }
        Form AuthorityDialog(){return new AuthorityPanel(this).dialog;}

        // Operate on a single signed revision. Never silently retry a mutation
        // against a new roster, even if the selected device name is unchanged.
        sealed partial class AuthorityPanel {
            readonly Shell shell;
            internal readonly Form dialog;
            readonly Label overview,detail,outcome,networkIdLabel;
            readonly ListView members;
            readonly TextBox fingerprint,networkId;
            readonly Button refresh,audit,grant,revoke,transfer,dissolve,import,invite,remove,exits;
            AuthorityRoster roster;
            bool waiting;
            static readonly string[] Scopes={"invite","remove","leave","exit"};
            static readonly string[] Labels={"邀请成员","移除成员","确认退网","出口授权"};
            internal AuthorityPanel(Shell owner){
                shell=owner;
                dialog=owner.Dialog("Norain  ·  权限管理",824,552);
                Txt(dialog,"权限管理",24,14,390,40,23,true);
                overview=Txt(dialog,"正在核对签名成员表…",25,56,774,28,14,false,Muted);
                audit=Btn(dialog,"管理记录",582,18,111,ShowAudit);
                refresh=Btn(dialog,"刷新",705,18,95,async()=>await Load());
                members=Grid(dialog,24,95,776,187,"成员|140","虚拟 IP|112","管理权限|236","有效期|164","再委派|80");
                members.Name="AuthorityMembers";
                members.SelectedIndexChanged+=(s,e)=>Update();
                detail=Txt(dialog,"",24,289,776,26,13,false,Muted);
                fingerprint=Input(dialog,24,319,776,32);
                fingerprint.Name="AuthorityFingerprint";fingerprint.AccessibleName="所选成员完整设备指纹";
                fingerprint.ReadOnly=true;fingerprint.BackColor=Pale;
                grant=Btn(dialog,"委派权限",24,365,120,GrantRights,true);
                grant.Name="AuthorityDelegate";
                revoke=Btn(dialog,"撤销委派",154,365,116,()=>ChangeOwner("revoke"));
                revoke.Name="AuthorityRevoke";
                transfer=Btn(dialog,"转移建网者",280,365,126,()=>ChangeOwner("transfer"));
                transfer.Name="AuthorityTransfer";
                networkIdLabel=Txt(dialog,"网络指纹",24,365,76,36,14,true);
                networkId=Input(dialog,102,367,445,32);
                networkId.Name="NetworkIdentity";networkId.AccessibleName="固定网络指纹";
                networkId.ReadOnly=true;networkId.BackColor=Pale;networkId.Font=Face(11);
                invite=Btn(dialog,"邀请成员",558,365,116,()=>Import(true));
                remove=Btn(dialog,"移除成员",684,365,116,()=>ChangeOwner("remove"));
                invite.Name="AuthorityInvite";remove.Name="AuthorityRemove";
                remove.ForeColor=Red;
                outcome=Txt(dialog,"",24,408,776,59,14,false,Muted);
                import=Btn(dialog,"导入签名成员表",24,489,164,()=>Import(false));
                dissolve=Btn(dialog,"解散网络",200,489,116,()=>ChangeOwner("dissolve"));
                dissolve.Name="AuthorityDissolve";dissolve.ForeColor=Red;
                exits=Btn(dialog,"出口授权管理",328,489,145,()=>shell.ManageExitAuthority(dialog));
                exits.Name="AuthorityExits";
                var close=Btn(dialog,"关闭",704,489,96,dialog.Close);
                dialog.CancelButton=close;
                dialog.FormClosing+=(s,e)=>{if(waiting&&!shell.closing&&e.CloseReason==CloseReason.UserClosing)e.Cancel=true;};
                dialog.Shown+=async(s,e)=>{
                    var available=members.ClientSize.Width-SystemInformation.VerticalScrollBarWidth-4;
                    int[] weights={19,15,34,21,11};
                    for(int i=0;i<weights.Length;i++)members.Columns[i].Width=available*weights[i]/100;
                    members.SmallImageList.ImageSize=new Size(1,Math.Min(255,(int)(members.Font.Size*2.5)));
                    await Load();
                };
                Update();
            }
            AuthorityMember Selected {
                get{return members.SelectedItems.Count==1?(AuthorityMember)members.SelectedItems[0].Tag:null;}
            }
            static string ScopeList(string[] scopes){
                if(scopes==null||scopes.Length==0)return "无";
                return String.Join("、",scopes.Select(s=>{
                    int i=Array.IndexOf(Scopes,s);return i<0?s:Labels[i];
                }));
            }
            static string LocalTime(string value){
                if(String.IsNullOrEmpty(value))return "长期";
                DateTimeOffset date;
                return DateTimeOffset.TryParse(value,CultureInfo.InvariantCulture,DateTimeStyles.None,out date)?
                    date.ToLocalTime().ToString("yyyy-MM-dd HH:mm"):value;
            }
            string Name(string id){
                var m=roster.Find(id);
                return m==null?(id??""):m.name;
            }
            bool Compatible {get{return shell.authorityCoreVersion==Program.Version;}}
            void Update(){
                var m=Selected;
                bool loaded=!waiting&&roster!=null,edit=loaded&&Compatible&&roster.Current;
                bool owner=edit&&roster.IsOwner,shared=roster!=null&&roster.shared;
                var me=edit?roster.Find(roster.device_id):null;
                bool other=edit&&m!=null&&m.id!=roster.device_id&&(shared||m.id!=roster.owner_id);
                bool issued=other&&m.issuer==roster.device_id;
                members.Enabled=!waiting;
                refresh.Enabled=!waiting;audit.Enabled=loaded;
                grant.Visible=revoke.Visible=transfer.Visible=!shared;
                networkId.Visible=networkIdLabel.Visible=shared;
                networkId.Text=shared?roster.owner_id:"";
                grant.Enabled=!shared&&other&&(owner||me.active&&me.redelegate&&(issued||String.IsNullOrEmpty(m.issuer)));
                revoke.Enabled=!shared&&other&&(owner||issued&&me.active&&me.redelegate)&&!String.IsNullOrEmpty(m.issuer);
                transfer.Enabled=other&&owner;
                dissolve.Enabled=owner||edit&&shared;
                import.Enabled=edit;
                exits.Enabled=edit&&(shared||owner||me.Has("exit"));
                invite.Enabled=edit&&(shared||owner||me.Has("invite"));
                remove.Enabled=other&&(shared||owner||me.Has("remove")&&(issued||String.IsNullOrEmpty(m.issuer)));
                fingerprint.Text=m==null?"":m.id;
                detail.Text=m==null?"选择成员查看完整设备指纹和可用操作。":m.name+"    ·    完整设备指纹"+
                    (String.IsNullOrEmpty(m.issuer)?"":"    ·    授权人  "+Name(m.issuer));
            }
            async Task Load(string result=null){
                if(waiting||dialog.IsDisposed)return;
                string selected=Selected==null?null:Selected.id;
                waiting=true;Update();
                try{
                    var data=await shell.host.ReadAuthority();
                    if(dialog.IsDisposed)return;
                    roster=data;
                    overview.Text=shell.host.NetworkLabel+"    ·    本机  "+Name(data.device_id)+"    ·    "+
                        (data.shared?"全员共管":"建网者  "+Name(data.owner_id))+"    ·    成员表 v"+data.version;
                    members.BeginUpdate();
                    try{
                        members.Items.Clear();
                        foreach(var m in data.members){
                            bool owner=m.id==data.owner_id,assigned=!String.IsNullOrEmpty(m.issuer);
                            string rights=data.shared?"全员共管":owner?"建网者":assigned?ScopeList(m.scopes):"普通成员";
                            string until=assigned?(m.active?"":"已过期  ")+LocalTime(m.expires):"—";
                            var row=new ListViewItem(new[]{m.name,m.ip,rights,until,data.shared||!assigned?"—":m.redelegate?"允许":"禁止"}){
                                Name=m.id,Tag=m,ForeColor=m.id==data.device_id?Accent:Ink
                            };
                            members.Items.Add(row);
                            if(m.id==selected)row.Selected=true;
                        }
                    }finally{members.EndUpdate();}
                    outcome.ForeColor=!Compatible?Red:result==null?Muted:Accent;
                    outcome.Text=!Compatible?"仅供查看。请先将当前运行的核心升级到桌面端相同版本。":
                        result??(data.state=="dissolved"?"网络已解散。其他设备收到签名通知后生效。":
                        data.shared?"所有成员均可邀请成员、移除其他成员或解散网络。加入时请核对固定网络指纹。出口授权仍由提供出口的设备确认。":
                        "启用委派、转移或解散前，请将所有成员升级到 3.3.1 或更高的兼容版本。成员更新可能暂时中断连接。");
                }catch(Exception ex){
                    if(dialog.IsDisposed)return;
                    roster=null;members.Items.Clear();overview.Text="无法读取成员表";
                    outcome.ForeColor=Red;outcome.Text=(result==null?"":result+"  ")+ex.Message;
                }finally{waiting=false;if(!dialog.IsDisposed)Update();}
            }
            static string ActionName(string action){
                switch(action){
                    case "delegate":return "委派权限";
                    case "revoke":return "撤销委派";
                    case "transfer":return "转移建网者";
                    case "dissolve":return "解散网络";
                    case "invite":return "邀请成员";
                    case "remove":return "移除成员";
                    case "leave":return "确认退网";
                    case "import":return "导入签名成员表";
                    default:return action;
                }
            }
            void ShowAudit(){
                if(waiting||roster==null)return;
                var lines=new StringBuilder();
                foreach(var entry in (roster.audit??new AuthorityEvent[0]).Reverse()){
                    lines.AppendLine("v"+entry.version+"   "+ActionName(entry.action)+"   "+LocalTime(entry.at));
                    lines.AppendLine("操作人  "+Name(entry.actor));
                    lines.AppendLine("指纹    "+entry.actor);
                    if(!String.IsNullOrEmpty(entry.target)){
                        lines.AppendLine("目标    "+Name(entry.target));
                        lines.AppendLine("指纹    "+entry.target);
                    }
                    if(entry.action=="delegate")lines.AppendLine("范围    "+ScopeList(entry.scopes)+"   至 "+LocalTime(entry.expires)+
                        (entry.redelegate?"   允许再委派":"   不允许再委派"));
                    lines.AppendLine();
                }
                using(var d=shell.Dialog("Norain  ·  管理记录",724,488)){
                    Txt(d,"签名管理记录   ·   当前版本 v"+roster.version,22,12,675,40,19,true);
                    var body=Input(d,22,64,680,343,true);
                    body.ReadOnly=true;body.BackColor=Pale;
                    body.Text=lines.Length==0?"还没有签名管理记录。旧版成员表不含逐项操作记录。":lines.ToString();
                    body.Select(0,0);
                    d.CancelButton=Btn(d,"关闭",598,428,104,d.Close);
                    d.ShowDialog(dialog);
                }
            }
            internal Form DelegationDialog(AuthorityMember target,AuthorityMember me,bool owner){
                var d=shell.Dialog("Norain  ·  委派权限",672,403);
                Txt(d,"委派给 "+target.name,22,12,626,36,20,true);
                var id=Input(d,22,55,628);id.ReadOnly=true;id.Text=target.id;id.BackColor=Pale;
                Txt(d,"选择权限范围",22,98,263,30,15,true);
                var choices=new List<CheckBox>();
                var confirm=Btn(d,"核对授权",528,344,122,()=>d.DialogResult=DialogResult.OK,true);
                confirm.Name="ConfirmGrant";confirm.Enabled=false;
                for(int i=0;i<Scopes.Length;i++){
                    var scope=Scopes[i];
                    var box=Add(d,new CheckBox{Name="Allow"+scope,Text=Labels[i],Enabled=owner||me.Has(scope),
                        ForeColor=Ink,Tag=scope},22+i*157,132,154,34);
                    choices.Add(box);
                    box.CheckedChanged+=(s,e)=>confirm.Enabled=choices.Any(c=>c.Enabled&&c.Checked);
                }
                Txt(d,"有效期",22,184,79,30);
                var ttl=Input(d,99,182,130);ttl.Name="AuthorityTTL";ttl.Text="24h";
                Txt(d,"例如 30m 或 24h。0 表示长期有效。",247,183,402,31,14,false,Muted);
                Add(d,new CheckBox{Name="Redelegate",Text="允许该成员将上述权限继续委派给其他成员",
                    Enabled=owner||me.redelegate,ForeColor=Ink},22,222,626,35);
                Txt(d,"新授权将替换此成员已有的管理授权。再委派不得超出自己的权限范围和有效期。"+
                    "出口授权只允许提交申请，须由建网者在本机批准。",22,262,628,59,14,false,Muted);
                d.CancelButton=Btn(d,"取消",407,344,105,d.Close);
                return d;
            }
            void GrantRights(){
                var target=Selected;
                if(!grant.Enabled||target==null)return;
                using(var d=DelegationDialog(target,roster.Find(roster.device_id),roster.IsOwner)){
                    if(d.ShowDialog(dialog)!=DialogResult.OK)return;
                    var selected=Scopes.Where(s=>((CheckBox)d.Controls["Allow"+s]).Checked).ToArray();
                    var ttl=d.Controls["AuthorityTTL"].Text.Trim();
                    var onward=((CheckBox)d.Controls["Redelegate"]).Checked;
                    if(selected.Length==0||String.IsNullOrEmpty(ttl)){
                        outcome.ForeColor=Red;outcome.Text="请指定至少一项权限和有效期。";return;
                    }
                    var extra=new List<string>{"-scopes",String.Join(",",selected),"-ttl",ttl};
                    if(onward)extra.Add("-redelegate");
                    Confirm("delegate",target.id,target.name,ScopeList(selected)+"    ·    "+(ttl=="0"?"长期":ttl)+
                        (onward?"    ·    允许再委派":"    ·    禁止再委派"),extra);
                }
            }
            void ChangeOwner(string action){
                var target=action=="dissolve"?roster.Find(roster.device_id):Selected;
                if(target==null||waiting)return;
                var detail=action=="transfer"?"新建网者将取得最终管理权。你将成为普通成员，双方会交换虚拟 IP，现有委派将失效。":
                    action=="dissolve"?"解散无法撤销。其他成员收到新成员表后将停止使用此网络。离线设备需要同步后才会生效。":
                    action=="revoke"?"撤销该成员的管理权限和下级委派。更新后该成员仍可正常使用网络。":
                    "成员将失去网络访问权。当前连接会中断，如需重新加入，请重新签发邀请。";
                Confirm(action,target.id,target.name,detail,new string[0]);
            }
            void Import(bool isInvite){
                if(waiting||roster==null)return;
                using(var d=shell.Dialog(isInvite?"邀请成员":"导入新版成员表",676,304)){
                    Txt(d,isInvite?"选择对方的入网申请文件":"选择签名成员表文件",22,15,625,30,16,true);
                    var file=Input(d,22,51,511);
                    Btn(d,"浏览…",547,49,107,()=>{
                        using(var picker=new OpenFileDialog{RestoreDirectory=true,Filter=isInvite?"入网申请|*.request":"成员表|*.nri"}){
                            if(picker.ShowDialog(d)==DialogResult.OK)file.Text=picker.FileName;
                        }
                    });
                    Txt(d,isInvite?"申请设备完整指纹":roster.shared?"固定网络指纹":"新版成员表的建网者完整指纹",22,99,628,28,15,true);
                    var id=Input(d,22,133,632);
                    Txt(d,roster.shared?"请通过独立渠道核实指纹和文件来源。全员共管网络的指纹在创建者离开后保持不变。":
                        "请通过独立渠道核实指纹和文件来源。若发生所有权转移，请向新建网者核对指纹。",22,174,631,44,14,false,Muted);
                    d.CancelButton=Btn(d,"取消",407,241,112,d.Close);
                    Btn(d,"核对文件",533,241,121,()=>{
                        if(!File.Exists(file.Text.Trim())||!Regex.IsMatch(id.Text.Trim(),@"\A[0-9a-fA-F]{64}\z")){
                            MessageBox.Show(d,"请选择现有文件并填写完整的 64 位十六进制指纹。");return;
                        }
                        d.DialogResult=DialogResult.OK;
                    },true);
                    if(d.ShowDialog(dialog)!=DialogResult.OK)return;
                    try{
                        string path=Path.GetFullPath(file.Text.Trim()),digest;
                        using(var input=File.OpenRead(path))
                        using(var sha=System.Security.Cryptography.SHA256.Create()){
                            if(input.Length>2*1024*1024)throw new IOException("签名文件不能超过 2 MiB。");
                            digest=BitConverter.ToString(sha.ComputeHash(input)).Replace("-","").ToLowerInvariant();
                        }
                        Confirm(isInvite?"invite":"import",id.Text.Trim().ToLowerInvariant(),isInvite?"申请设备":roster.shared?"网络指纹":"新版建网者",
                            Path.GetFileName(path)+(isInvite&&roster.shared?"\n新成员同样有权移除其他成员或解散整个网络。":""),new[]{"-file",path,"-sha256",digest});
                    }catch(Exception ex){outcome.ForeColor=Red;outcome.Text=ex.Message;}
                }
            }
            async void Confirm(string action,string id,string target,string warning,IEnumerable<string> extra){
                if(waiting||roster==null||!roster.Current||!Compatible)return;
                waiting=true;Update();
                var args=new[]{"authority",action,"-id",id,"-version",roster.version.ToString(CultureInfo.InvariantCulture)}
                    .Concat(extra).ToArray();
                string result=null;
                try{
                    outcome.ForeColor=Muted;outcome.Text="正在核对当前成员表和权限…";
                    var preview=await shell.host.AuthorityCommand(args);
                    if(dialog.IsDisposed||shell.closing)return;
                    string question=ActionName(action)+"    ·    "+target+"\n\n"+warning+"\n\n请核对以下变更和完整指纹。\n"+preview.Trim();
                    if(MessageBox.Show(dialog,question,"Norain  ·  确认"+ActionName(action),MessageBoxButtons.OKCancel,
                        MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.OK){
                        outcome.Text="已取消，没有修改。";return;
                    }
                    outcome.Text="正在保存签名成员表…";
                    result=(await shell.host.AuthorityCommand(args.Concat(new[]{"-apply"}).ToArray())).Trim();
                    if(dialog.IsDisposed||shell.closing)return;
                    if(action=="invite"||action=="transfer"||action=="dissolve"){
                        var reference=action=="invite"?(roster.shared?"固定网络指纹":"建网者指纹")+"  "+roster.owner_id:
                            action=="transfer"?"新建网者指纹  "+id:"";
                        MessageBox.Show(dialog,result+"\n"+reference+"\n\n请将新版 network.nri 交给需要同步的成员。请勿发送 .key 文件。","签名成员表已保存",
                            MessageBoxButtons.OK,MessageBoxIcon.Information);
                    }
                }catch(Exception ex){
                    if(!dialog.IsDisposed){outcome.ForeColor=Red;outcome.Text=ex.Message;}
                }finally{waiting=false;if(!dialog.IsDisposed)Update();}
                if(result!=null)await Load(result);
            }
        }
    }
}
