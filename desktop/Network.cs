using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace Norain {
    sealed partial class Shell {
        Panel welcome,network;
        Topology topology;
        ListView peers;
        Label device, address, summary, traffic;
        Button invite,leave,remove;
        string PickFile(string filter){
            using(var d=new OpenFileDialog{Filter=filter,RestoreDirectory=true})return d.ShowDialog(this)==DialogResult.OK?d.FileName:null;
        }
        void IdentityResult(Reply r){ ShowText("申请与身份信息",r.Message); }
        void Invitation(bool owner){
            using(var d=Dialog(owner?"邀请设备":"加入网络",596,300)){
                Txt(d,owner?"选择对方的 .request 申请文件":"选择建网者签发的 .nri 邀请文件",22,17,545);
                var file=Input(d,22,49,438);
                Btn(d,"浏览…",470,47,103,()=>{var p=PickFile(owner?"申请文件|*.request":"签名邀请|*.nri");if(p!=null)file.Text=p;});
                Txt(d,owner?"对方设备指纹":"建网者指纹",22,102,530);
                var id=Input(d,22,134,551);
                Txt(d,"请通过独立渠道核对完整指纹，仅向可信成员发送签名文件。",22,174,550,28,13,false,Muted);
                Btn(d,"取消",348,235,100,()=>d.Close());
                Btn(d,owner?"签发邀请":"加入网络",459,235,114,()=>{
                    if(file.Text.Trim()==""||id.Text.Trim().Length!=64){MessageBox.Show(d,"请选择文件并填写 64 位指纹。");return;}
                    d.DialogResult=DialogResult.OK;
                },true);
                if(d.ShowDialog(this)==DialogResult.OK)
                    Act(new{Action=owner?"invite":"join",Folder=file.Text.Trim(),ID=id.Text.Trim()},IdentityResult);
            }
        }
        void NetworkPage(){
            var p=pages[0];
            welcome=Add(p,new Panel(),0,0,850,564);
            var top=Add(welcome,new DevicePanel{BackColor=Sea},0,0,850,148);
            Txt(top,"连接你的设备",26,24,460,46,26,true,Color.White);
            Txt(top,"创建私有网络，或申请加入已有网络。",28,74,545,50,15,false,Color.White);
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
            Txt(left,"例如 192.168.1.10:40660。仅主动连接时可留空，网络中至少要有一台设备能接收入站连接。",22,204,385,68,13,false,Muted);
            Btn(left,"创建网络",22,307,150,()=>Act(new{Action="create",Name=name.Text.Trim(),Peer=addr.Text.Trim()},IdentityResult),true);
            Btn(left,"生成入网申请",184,307,170,()=>Act(new{Action="request",Name=name.Text.Trim(),Peer=addr.Text.Trim()},IdentityResult));
            var right=Box(welcome,454,166,396,384,"加入已有网络");
            int dy=63;
            foreach(string t in new[]{"填写本机信息并生成入网申请。","将申请文件和指纹交给建网者。","收到邀请后核对建网者指纹并导入。"}){
                Txt(right,((dy-63)/58+1).ToString("00"),22,dy,42,37,15,true,Accent);
                Txt(right,t,63,dy,311,37,14);dy+=58;
            }
            Txt(right,"请妥善保管设备密钥，勿发送 .key 文件。",22,242,352,32,13,false,Muted);
            Btn(right,"导入签名邀请",22,307,170,()=>Invitation(false),true);
            network=Add(p,new Panel{Visible=false},0,0,850,574);
            var hero=Add(network,new DevicePanel{BackColor=Sea},0,0,850,172);
            Txt(hero,"本机设备",22,16,360,26,13,false,Color.FromArgb(188,218,218));
            device=Txt(hero,"",22,40,440,49,32,true,Color.White);
            address=Txt(hero,"",22,89,440,33,19,true,Mint);
            summary=Txt(hero,"",22,124,440,30,13,false,Color.FromArgb(210,232,230));
            topology=Add(hero,new Topology(this),452,6,375,160);
            var members=Box(network,0,190,850,374,"网络成员");
            invite=Btn(members,"邀请设备",702,14,126,()=>Invitation(true),true);
            leave=Btn(members,"退出网络",702,14,126,()=>{if(Ask("退出后需要新的邀请。建网者须在线，确认退出？"))Act(new{Action="leave"});});
            peers=Grid(members,20,64,809,185,"成员|150","虚拟 IP|148","连接路径|150","控制通道|108","直连流量|120","中继流量|112");
            peers.DoubleClick+=(s,e)=>PeerDetail();
            peers.SelectedIndexChanged+=(s,e)=>{topology.Invalidate();UpdateTraffic();};
            traffic=Txt(members,"",22,252,800,40,13,false,Muted);
            Btn(members,"发送文件",22,311,113,()=>WithPeer(m=>{Tab(2);to.Text=m.Name;}),true);
            Btn(members,"连接诊断",146,311,113,PeerDetail);
            remove=Btn(members,"移除成员",706,311,122,()=>WithPeer(m=>{if(Ask("确认移除 "+m.Name+"？"+(state.LegacyProxy?"\n旧策略将在系统网卡启动时恢复，缺少出口可能导致断网。建议先停止代理。":state.Mode!=""||state.AutoProxy?"\n成员表更新会重建连接。若没有可用出口，代理不会自动接管，系统将使用原网络。":"")))Act(new{Action="remove",Name=m.Name});}));
            remove.ForeColor=Red;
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
            welcome.Visible=state==null;network.Visible=state!=null;if(state==null){topology.ResetPeers(null);return;}
            var s=state;
            device.Text=s.Device;address.Text=s.IP;
            summary.Text=s.Summary;
            topology.ResetPeers(s.Peers);
            invite.Visible=remove.Visible=s.Device==s.Owner;leave.Visible=!invite.Visible;
            Rows(peers,s.Peers.Select(m=>new ListViewItem(new[]{m.Name,m.IP,m.Route,m.ControlText,m.DirectText,m.RelayText}){Name=m.IP}).ToArray());
            UpdateTraffic();
        }
    }
}
