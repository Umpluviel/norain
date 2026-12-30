using System;
using System.Linq;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace Norain {
    public sealed partial class Host {
        internal Task<string> ExitAccess(params string[] args){
            return RunEmbeddedCLI(new[]{"-dir",Folder,"proxy","access"}.Concat(args));
        }
    }
    sealed partial class Shell {
        sealed class ExitReview {
            public string Actor,ActorName,Target,TargetName,Action,ExitName,Digest,Provider;
            public ulong Version;
        }
        async void ManageExitAuthority(Form parent){
            try{
                var r=await host.ReadAuthority();
                if(parent.IsDisposed)return;
                if(!r.Current||r.Find(r.device_id)==null)throw new InvalidOperationException("本机已不在成员表中，请刷新。");
                bool propose=!r.IsOwner;
                if(r.shared){
                    using(var choice=Dialog("Norain  ·  共管出口授权",590,190)){
                        Txt(choice,"出口设备保留最终审批权。申请文件并不会自动开启或授权任何出口。",22,18,540,66,15,false,Muted);
                        Btn(choice,"向其他出口申请",22,108,172,()=>choice.DialogResult=DialogResult.Yes);
                        Btn(choice,"审批本机出口申请",204,108,188,()=>choice.DialogResult=DialogResult.No,true);
                        choice.CancelButton=Btn(choice,"取消",430,108,134,choice.Close);
                        var answer=choice.ShowDialog(parent);
                        if(answer!=DialogResult.Yes&&answer!=DialogResult.No)return;
                        propose=answer==DialogResult.Yes;
                    }
                }
                if(propose){
                    if(!r.shared&&!r.Find(r.device_id).Has("exit"))throw new InvalidOperationException("需要有效的出口授权委派。");
                    using(var d=Dialog("Norain  ·  出口授权申请",700,407)){
                        var providers=r.members.Where(x=>x.id!=r.device_id&&(r.shared||x.id==r.owner_id)).ToArray();
                        if(providers.Length==0)throw new InvalidOperationException("没有其他可选择的出口设备。");
                        AuthorityMember[] members=null;
                        Txt(d,"出口设备和指纹",22,16,650,32,17,true);
                        var source=Pick(d,22,55,652);
                        var providerID=Input(d,22,100,652,33);providerID.ReadOnly=true;
                        Txt(d,"使用该出口的成员和指纹",22,143,650,32,17,true);
                        var peer=Pick(d,22,182,372);
                        var action=Pick(d,405,182,268);
                        var id=Input(d,22,228,652,33);id.ReadOnly=true;
                        peer.SelectedIndexChanged+=(s,e)=>id.Text=peer.SelectedIndex<0?"":members[peer.SelectedIndex].id;
                        source.SelectedIndexChanged+=(s,e)=>{
                            if(source.SelectedIndex<0)return;
                            var selected=providers[source.SelectedIndex];
                            providerID.Text=selected.id;
                            peer.Items.Clear();
                            members=r.members.Where(x=>x.id!=selected.id&&(r.shared||x.id!=r.device_id)).ToArray();
                            peer.Items.AddRange(members.Select(m=>m.name+"  ·  "+m.ip+(m.id==r.device_id?"  ·  本机":"")).ToArray());
                            if(members.Length>0)peer.SelectedIndex=0;
                        };
                        source.Items.AddRange(providers.Select(m=>m.name+"  ·  "+m.ip).ToArray());source.SelectedIndex=0;
                        source.Enabled=r.shared;
                        if(members==null||members.Length==0)throw new InvalidOperationException("没有其他可操作的成员。");
                        action.Items.AddRange(new[]{"允许使用此出口","撤销出口授权"});action.SelectedIndex=0;
                        Txt(d,"请核对完整指纹。申请在 30 分钟内有效，由指定出口本机批准后才会生效。",22,268,652,53,14,false,Muted);
                        Btn(d,"签名并另存",22,336,155,()=>{d.DialogResult=DialogResult.OK;},true);
                        d.CancelButton=Btn(d,"取消",547,336,126,d.Close);
                        if(d.ShowDialog(parent)!=DialogResult.OK)return;
                        using(var save=new SaveFileDialog{Title="保存签名申请到新文件",Filter="Norain 出口申请|*.nra",FileName="Exit-"+members[peer.SelectedIndex].name+".nra"}){
                            if(save.ShowDialog(parent)!=DialogResult.OK)return;
                            var message=await host.ExitAccess(action.SelectedIndex==0?"grant":"revoke","-provider",providerID.Text,"-id",id.Text,"-out",save.FileName);
                            if(!parent.IsDisposed)MessageBox.Show(parent,message,"出口申请");
                        }
                    }
                    return;
                }
                using(var open=new OpenFileDialog{Title="审批本机出口授权",Filter="Norain 出口申请|*.nra|所有文件|*.*"}){
                    if(open.ShowDialog(parent)!=DialogResult.OK)return;
                    var json=await host.ExitAccess("review","-file",open.FileName,"-json");
                    if(parent.IsDisposed)return;
                    var v=new JavaScriptSerializer().Deserialize<ExitReview>(json);
                    if(v==null||String.IsNullOrEmpty(v.Digest)||v.Digest.Length!=64||r.version!=v.Version||v.Provider!=r.device_id)
                        throw new InvalidOperationException("审批摘要或成员版本已变化，请刷新。");
                    string text=(v.Action=="grant"?"授权使用":"撤销使用")+"本机出口  "+v.ExitName+"  ·  成员表 v"+v.Version+"\n"+v.Provider+
                        "\n\n申请人  "+v.ActorName+"\n"+v.Actor+"\n\n目标成员  "+v.TargetName+"\n"+v.Target+
                        "\n\n请核对双方指纹。批准会重启本机出口并中断该出口的现有连接。确认批准？";
                    if(MessageBox.Show(parent,text,"审批出口授权",MessageBoxButtons.OKCancel,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.OK)return;
                    var result=await host.ExitAccess("review","-file",open.FileName,"-approve",v.Digest);
                    if(!parent.IsDisposed)MessageBox.Show(parent,result,"出口审批");
                }
            }catch(Exception e){if(!parent.IsDisposed)MessageBox.Show(parent,e.Message,"出口授权",MessageBoxButtons.OK,MessageBoxIcon.Warning);}
        }
    }
}
