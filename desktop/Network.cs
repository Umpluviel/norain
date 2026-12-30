using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace Norain {
    sealed partial class Shell {
        Panel welcome,network;
        Topology topology;
        ListView peers;
        Label device, address, summary, traffic;
        Button invite,leave,remove;
        const string SharedConsequences="全员共管网络没有专属管理员。现在和以后加入的每一位成员都可以邀请新人、移除任何其他成员（包括创建者），也可以解散整个网络。\n\n网络模式在创建后不可切换。出口共享仍须由提供出口的设备自行确认。";
        sealed class InvitationPreview {public bool shared;public string sha256;}
        Action refreshEnrollment;
        string PickFile(string filter){
            using(var d=new OpenFileDialog{Filter=filter,RestoreDirectory=true})return d.ShowDialog(this)==DialogResult.OK?d.FileName:null;
        }
        void IdentityResult(Reply r){ ShowText("申请与身份信息",r.Message); }
        async void JoinInvitation(string file,string ownerId){
            if(busy||closing)return;
            if(authorityCoreVersion!=Program.Version){
                Act(new{Action="join",Folder=file,ID=ownerId},IdentityResult);
                return;
            }
            busy=true;WaitFor("正在核对邀请和网络模式…");
            try{
                var reply=await host.Request(new{Action="join-preview",Folder=file,ID=ownerId});
                if(closing)return;
                var info=new JavaScriptSerializer().Deserialize<InvitationPreview>(reply.Message);
                if(info==null||String.IsNullOrEmpty(info.sha256)||info.sha256.Length!=64)
                    throw new InvalidDataException("无法核实邀请，请检查文件和当前核心版本。");
                if(info.shared&&!Ask(SharedConsequences+"\n\n网络指纹\n"+ownerId+"\n\n确认加入这个全员共管网络？"))return;
                WaitFor("正在导入核对过的签名邀请…");
                var joined=await host.Request(new{Action="join",Folder=file,ID=ownerId,SHA256=info.sha256});
                if(!closing)IdentityResult(joined);
            }catch(Exception ex){
                if(!closing)MessageBox.Show(this,ex.Message,"导入签名邀请",MessageBoxButtons.OK,MessageBoxIcon.Warning);
            }finally{busy=false;if(!closing)WaitFor(null);}
            if(!closing)await RefreshState();
        }
        void Invitation(bool owner){
            using(var d=Dialog(owner?"邀请设备":"加入网络",596,300)){
                Txt(d,owner?"选择对方的 .request 申请文件":"选择有邀请权限的成员签发的 .nri 文件",22,17,545);
                var file=Input(d,22,49,438);
                Btn(d,"浏览…",470,47,103,()=>{var p=PickFile(owner?"申请文件|*.request":"签名邀请|*.nri");if(p!=null)file.Text=p;});
                Txt(d,owner?"对方设备指纹":"建网者指纹（全员共管请填写固定网络指纹）",22,102,530);
                var id=Input(d,22,134,551);
                Txt(d,"请通过独立渠道核对完整指纹，仅向可信成员发送签名文件。",22,174,550,28,13,false,Muted);
                Btn(d,"取消",348,235,100,()=>d.Close());
                Btn(d,owner?"签发邀请":"加入网络",459,235,114,()=>{
                    if(file.Text.Trim()==""||id.Text.Trim().Length!=64){MessageBox.Show(d,"请选择文件并填写 64 位指纹。");return;}
                    d.DialogResult=DialogResult.OK;
                },true);
                if(d.ShowDialog(this)!=DialogResult.OK)return;
                var fingerprint=id.Text.Trim().ToLowerInvariant();
                if(owner){
                    if(state!=null&&state.Shared&&!Ask("邀请此设备加入全员共管网络？新成员也可以移除其他成员或解散网络。\n\n设备指纹\n"+fingerprint))return;
                    Act(new{Action="invite",Folder=file.Text.Trim(),ID=fingerprint},IdentityResult);
                }else JoinInvitation(file.Text.Trim(),fingerprint);
            }
        }
        void NetworkPage(){
            var p=pages[0];
            welcome=Add(p,new Panel(),0,0,850,564);
            var top=Add(welcome,new DevicePanel{BackColor=Sea},0,0,850,148);
            var headline=Txt(top,"连接你的设备",26,24,460,46,26,true,Color.White);
            var caption=Txt(top,"创建私有网络，或申请加入已有网络。",28,74,545,50,15,false,Color.White);
            Add(top,new Topology(this),565,6,273,136);
            var left=Box(welcome,0,166,436,384,"设置本机身份");
            Txt(left,"设备名称",22,61,390);
            var name=Input(left,22,90,390);
            name.Text=new string(Environment.MachineName.Where(c=>c<128&&(char.IsLetterOrDigit(c)||c=='-'||c=='_')).Take(32).ToArray());
#if UITEST
            name.Text="Luna";
#endif
            Txt(left,"其他设备可达的 IP 和端口",22,133,392);
            var addr=Input(left,22,164,390);
            var help=Txt(left,"例如 192.168.1.10:40660。仅主动连接时可留空，网络中至少要有一台设备能接收入站连接。",22,204,385,52,13,false,Muted);
            var shared=Add(left,new CheckBox{Name="SharedNetwork",Text="无管理网络（全员共管，仅建网生效）",Checked=false,
                ForeColor=Ink,Cursor=Cursors.Hand},22,260,388,34);
            var create=Btn(left,"创建网络",22,307,150,()=>{
                if(shared.Checked&&!Ask(SharedConsequences+"\n\n所有成员都需要支持此模式的版本。确认创建全员共管网络？"))return;
                Act(new{Action=shared.Checked?"create-shared":"create",Name=name.Text.Trim(),Peer=addr.Text.Trim()},IdentityResult);
            },true);
            shared.CheckedChanged+=(s,e)=>create.Text=shared.Checked?"创建共管网络":"创建网络";
            var request=Btn(left,"生成入网申请",184,307,170,()=>Act(new{Action="request",Name=name.Text.Trim(),Peer=addr.Text.Trim()},IdentityResult));
            var right=Box(welcome,454,166,396,384,"加入已有网络");
            int dy=63;
            foreach(string t in new[]{"填写本机信息并生成入网申请。","将申请和指纹交给有邀请权限的成员。","核对建网者或共管网络指纹，导入邀请。"}){
                Txt(right,((dy-63)/58+1).ToString("00"),22,dy,42,37,15,true,Accent);
                Txt(right,t,63,dy,311,37,14);dy+=58;
            }
            Txt(right,"请妥善保管设备密钥，勿发送 .key 文件。",22,242,352,32,13,false,Muted);
            var join=Btn(right,"导入签名邀请",22,307,170,()=>Invitation(false),true);
            // A signed departure keeps the existing device. Never substitute the
            // machine name or an edited address when requesting a fresh invite.
            bool inspecting=false,identified=false;
            refreshEnrollment=async()=>{
                shared.Enabled=create.Enabled&&authorityCoreVersion==Program.Version;
                if(state!=null){identified=false;return;}
                if(inspecting||identified||!File.Exists(Path.Combine(host.Folder,"device.key")))return;
                inspecting=true;
                try{
                    var entry=(await host.Networks()).Single(n=>n.name==host.NetworkName);
                    if(closing||state!=null||!String.IsNullOrEmpty(entry.error))return;
                    bool departed=entry.state=="revoked",ended=entry.state=="dissolved";
                    if(!departed&&!ended&&entry.state!="pending")return;
                    identified=true;
                    name.Text=entry.device;name.ReadOnly=addr.ReadOnly=true;addr.Text="";
                    create.Enabled=!departed&&!ended;
                    request.Enabled=join.Enabled=!ended;
                    if(!create.Enabled){shared.Checked=false;shared.Enabled=false;}
                    headline.Text=ended?"网络已解散":departed?"本机已退出网络":"等待入网邀请";
                    caption.Text=ended?"可从“切换”添加独立网络。原网络的邀请已失效。":
                        departed?"可生成新的申请，或直接导入原网络签发的新版邀请。":"可重新生成申请，收到签名邀请后核对指纹并导入。";
                    help.Text=ended?(host.IsPrimary?"此主网络已停止使用。请从“切换”添加其他网络。":"此网络已停止使用。退出并停止节点后，可在其他网络窗口归档本机记录。"):
                        "沿用原设备身份和已保存的地址，无需重新填写。要更换身份，请从“切换”添加独立网络。";
                }catch(Exception ex){if(!closing)Note(ex.Message,true);}
                finally{inspecting=false;}
            };
            network=Add(p,new Panel{Visible=false},0,0,850,574);
            var hero=Add(network,new DevicePanel{BackColor=Sea},0,0,850,172);
            Txt(hero,"本机设备",22,16,360,26,13,false,Color.FromArgb(188,218,218));
            device=Txt(hero,"",22,40,440,49,32,true,Color.White);
            address=Txt(hero,"",22,89,440,33,19,true,Mint);
            summary=Txt(hero,"",22,124,440,30,13,false,Color.FromArgb(210,232,230));
            topology=Add(hero,new Topology(this),452,6,375,160);
            var members=Box(network,0,190,850,374,"");
            Txt(members,"网络成员",22,15,200,32,18,true);
            Btn(members,"权限管理",565,14,126,ManageAuthority);
            invite=Btn(members,"邀请设备",702,14,126,()=>Invitation(true),true);
            leave=Btn(members,"退出网络",706,311,122,()=>{
                if(state==null)return;
                if(state.Shared&&state.Peers.Length==0){
                    Note("你是最后一名成员，请在“权限管理”中解散网络。",true);return;
                }
                var need=state.Shared?"需要另一名成员在线确认。":"建网者或有权确认退网的成员须在线。";
                if(Ask("退出后需要新的邀请。"+need+"确认退出？"))Act(new{Action="leave"});
            });
            peers=Grid(members,20,64,809,185,"成员|150","虚拟 IP|148","连接路径|150","控制通道|108","直连流量|120","中继流量|112");
            peers.DoubleClick+=(s,e)=>PeerDetail();
            peers.SelectedIndexChanged+=(s,e)=>{topology.Invalidate();UpdateTraffic();};
            traffic=Txt(members,"",22,252,800,40,13,false,Muted);
            Btn(members,"发送文件",22,311,92,()=>WithPeer(m=>{Tab(2);to.Text=m.Name;}),true);
            Btn(members,"连接诊断",124,311,92,PeerDetail);
            remove=Btn(members,"移除成员",593,311,103,()=>WithPeer(RemoveSelectedPeer));
            remove.ForeColor=Red;
        }
        async void RemoveSelectedPeer(Peer selected){
            if(busy||closing||state==null)return;
            var revision=state.Version;
            string warning=state.LegacyProxy?"\n旧策略将在系统网卡启动时恢复，缺少出口可能导致断网。建议先停止代理。":
                state.Mode!=""||state.AutoProxy?"\n成员表更新会重建连接。若没有可用出口，代理不会自动接管，系统将使用原网络。":"";
            if(authorityCoreVersion!=Program.Version){
                if(Ask("确认移除 "+selected.Name+"？"+warning))Act(new{Action="remove",Name=selected.Name});
                return;
            }
            busy=true;
            try{
                var roster=await host.ReadAuthority();
                if(closing)return;
                var member=roster.members.SingleOrDefault(m=>m.ip==selected.IP&&m.name==selected.Name);
                if(!roster.Current||(!roster.shared&&!roster.IsOwner)||roster.version!=(ulong)revision||member==null||
                   member.id==roster.device_id||(!roster.shared&&member.id==roster.owner_id)){
                    Note("成员表已变更，请刷新并重新选择成员。",true);return;
                }
                if(!Ask("确认移除 "+member.name+"？\n请核对完整设备指纹\n"+member.id+"\n"+warning))return;
                await host.AuthorityCommand("authority","remove","-id",member.id,"-version",
                    roster.version.ToString(System.Globalization.CultureInfo.InvariantCulture),"-apply");
                if(!closing)Note("已移除 "+member.name);
            }catch(Exception ex){if(!closing)Note(ex.Message,true);}
            finally{busy=false;}
            if(!closing)await RefreshState();
        }
        void WithPeer(Action<Peer> action){
            var m=state==null||peers.SelectedItems.Count==0?null:state.Peers.FirstOrDefault(x=>x.IP==peers.SelectedItems[0].Name);
            if(m==null)Note("请先在成员列表中选择设备",true);else action(m);
        }
        void PeerDetail(){
            WithPeer(m=>ShowText(m.Name+"  /  连接诊断",m.IP+"\n"+m.ControlDetail+"\n"+m.ProtocolDetail+
              "\n数据路径  "+m.Path+"\n"+m.Reason+"\n最近收包  "+m.LastICE+
              "\nSTUN  "+string.Join(", ",m.STUN??new string[0])+"\n"+m.Diagnostic));
        }
        void UpdateTraffic(){
            if(state==null)return;
            var selected=peers.SelectedItems.Count==0?null:state.Peers.FirstOrDefault(x=>x.IP==peers.SelectedItems[0].Name);
            if(selected!=null)traffic.Text=selected.ControlDetail;
            else traffic.Text=state.Peers.Length==0?"暂无其他成员。邀请第一台设备开始通信。":"实线代表直连，虚线代表中继，空心点代表暂无路径。双击成员查看诊断。";
        }
        void UpdateNetwork(){
            refreshEnrollment();
            welcome.Visible=state==null;network.Visible=state!=null;if(state==null){topology.ResetPeers(null);return;}
            var s=state;
            device.Text=s.Device;address.Text=s.IP;
            summary.Text=s.Summary;
            topology.ResetPeers(s.Peers);
            invite.Visible=remove.Visible=s.Shared||s.Device==s.Owner;
            leave.Visible=s.Shared||s.Device!=s.Owner;
            Rows(peers,s.Peers.Select(m=>new ListViewItem(new[]{m.Name,m.IP,m.Route,m.ControlText,m.DirectText,m.RelayText}){Name=m.IP}).ToArray());
            UpdateTraffic();
        }
    }
}
