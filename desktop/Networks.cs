using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace Norain {
    sealed class NetworkEntry {
        public string name,state,device,ip,error,owner_id,device_id;
        public int slot;
        public string slot_error;
        public bool online,managed,shared;
        internal string Role {
            get {
                if(!String.IsNullOrEmpty(error))return "需检查";
                switch(state){
                    case "owner":return "建网者";
                    case "member":return shared?"全员共管":"成员";
                    case "pending":return "待邀请";
                    case "revoked":return "已退出";
                    case "dissolved":return "已解散";
                    case "empty":return "未入网";
                    default:return "未确认";
                }
            }
        }
        internal string Label {get{return name=="default"?"主网络 (default)":name;}}
        internal bool CanChange(string current){
            return name!="default"&&name!=current&&!online&&String.IsNullOrEmpty(error);
        }
    }

    public sealed partial class Host {
        internal string NetworkRoot {get;private set;}
        internal string NetworkName {get;private set;}
        internal bool IsPrimary {get{return NetworkName=="default";}}
        internal string NetworkLabel {get{return IsPrimary?"主网络":NetworkName=="主网络"?"主网络 (子网)":NetworkName;}}
        string networkCLI;

        void IdentifyNetwork(){
            NetworkRoot=Folder;NetworkName="default";
            var dir=new DirectoryInfo(Folder);
            if(dir.Parent==null||dir.Parent.Parent==null||
               !String.Equals(dir.Parent.Name,"networks",StringComparison.OrdinalIgnoreCase))return;
            if(String.Equals(dir.Name,"default",StringComparison.OrdinalIgnoreCase))
                throw new IOException("default 是主网络保留名称。");
            if((dir.Parent.Attributes&FileAttributes.ReparsePoint)!=0||
               (dir.Attributes&FileAttributes.ReparsePoint)!=0)
                throw new IOException("子网络必须是已创建的独立目录，不能使用目录链接。");
            NetworkRoot=dir.Parent.Parent.FullName;
            NetworkName=dir.Name;
        }

        // Use the embedded, hash-verified core, including when this UI is attached
        // to a pre-catalog node. Only the CLI owns alias validation and write.lock.
        Task<string> Catalog(params string[] args){
            return RunEmbeddedCLI(new[]{"-dir",NetworkRoot,"networks"}.Concat(args));
        }
        async Task<string> RunEmbeddedCLI(System.Collections.Generic.IEnumerable<string> tokens){
            if(disposed||networkCLI==null)throw new InvalidOperationException("请等待本机控制器就绪。");
            var info=new ProcessStartInfo(networkCLI,string.Join(" ",tokens.Select(Arg))){
                UseShellExecute=false,CreateNoWindow=true,WindowStyle=ProcessWindowStyle.Hidden,
                RedirectStandardOutput=true,StandardOutputEncoding=Encoding.UTF8,
                RedirectStandardError=true,StandardErrorEncoding=Encoding.UTF8
            };
            using(var cli=Process.Start(info)){
                var output=cli.StandardOutput.ReadToEndAsync();
                var error=cli.StandardError.ReadToEndAsync();
                if(!await Task.Run(()=>cli.WaitForExit(15000))){
                    if(!cli.HasExited)cli.Kill();
                    throw new IOException("本机命令执行超时。");
                }
                var text=await output;
                var detail=(await error).Trim();
                if(cli.ExitCode!=0)throw new IOException(detail==""?"本机命令未完成。":detail);
                return text;
            }
        }
        internal async Task<NetworkEntry[]> Networks(bool archived=false){
            var text=await Catalog(archived?"archived":"list","-json");
            var entries=new JavaScriptSerializer{MaxJsonLength=16*1024*1024}.Deserialize<NetworkEntry[]>(text);
            if(entries==null||entries.Any(n=>n.name=="default")==archived)
                throw new IOException("网络列表异常，请刷新后重试。");
            return entries;
        }
        internal Task AddNetwork(string alias){return Catalog("add",alias);}
        internal Task<string> ChangeNetwork(string action,NetworkEntry entry){
            if(!entry.CanChange(NetworkName))throw new InvalidOperationException("只能管理已停机的其他子网络。");
            if(action!="delete"&&action!="archive"&&action!="restore")throw new ArgumentException("无法识别的网络操作。");
            var id=String.IsNullOrEmpty(entry.device_id)?"none":entry.device_id;
            return Catalog(action,entry.name,"-apply","-device-id",id);
        }
        internal async Task OpenNetwork(string alias){
            var live=(await Networks()).SingleOrDefault(n=>n.name==alias);
            if(live==null)throw new IOException("选中的网络已不存在，请刷新。");
            if(!String.IsNullOrEmpty(live.error))throw new IOException(live.error);
            if(disposed)throw new ObjectDisposedException("Norain");
            var folder=alias=="default"?NetworkRoot:Path.Combine(NetworkRoot,"networks",alias);
            var tokens=new[]{"-dir",folder,"-skip-auto-tun"};
            if(live.online&&(await RunEmbeddedCLI(new[]{"-dir",folder,"desktop-resume"})).Trim()=="0")tokens=tokens.Concat(new[]{"-attach"}).ToArray();
#if UITEST
            else tokens=tokens.Concat(new[]{"-loopback","-family","4"}).ToArray();
#endif
            var info=new ProcessStartInfo(Application.ExecutablePath,string.Join(" ",tokens.Select(Arg))){
                UseShellExecute=false
            };
            info.EnvironmentVariables.Remove("NORAIN_UPGRADE_RESTORE");
#if UITEST
            info.EnvironmentVariables["NORAIN_UPGRADE_RESTORE"]="tray";
#endif
            using(Process.Start(info)){}
        }
    }

    sealed partial class Shell {
        Button networkSwitcher;
        bool managerVisible;
        void AddNetworkSwitcher(){
            networkSwitcher=Btn(rail,"",14,84,176,ManageNetworks,false,40);
            networkSwitcher.BackColor=Color.FromArgb(35,82,83);
            networkSwitcher.FlatAppearance.MouseOverBackColor=Color.FromArgb(42,98,94);
            networkSwitcher.AccessibleName="管理多个网络，当前网络 "+host.NetworkLabel;
            networkSwitcher.Enabled=false;
            networkSwitcher.Paint+=(s,e)=>{
                var b=networkSwitcher;
                var flags=TextFormatFlags.NoPadding|TextFormatFlags.NoPrefix|TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine;
                TextRenderer.DrawText(e.Graphics,host.NetworkLabel,b.Font,
                    new Rectangle(Px(11),0,b.Width-Px(76),b.Height),Color.White,flags|TextFormatFlags.EndEllipsis);
                TextRenderer.DrawText(e.Graphics,"切换  ▾",DisplayFont(Px(13),false),
                    new Rectangle(b.Width-Px(64),0,Px(55),b.Height),Mint,flags|TextFormatFlags.Right);
            };
        }
        bool CanStartTun(){
            // Do not stop the current userspace node if another network already
            // has the global Windows TUN lease. The core rechecks on activation.
            if(!SystemAdapterBusy())return true;
            Note("系统网卡已被占用。要单独接管，请先在原窗口停用系统网卡或停止共享网卡。",true);
            return false;
        }
        static bool SystemAdapterBusy(){
            try{
                EventWaitHandle handle;
                if(!EventWaitHandle.TryOpenExisting(@"Global\Norain3.SystemTunnel",out handle))return false;
                handle.Dispose();
            }catch(UnauthorizedAccessException){}
            return true;
        }
        void ManageNetworks(){
            if(managerVisible||closing)return;
            managerVisible=true;
            try{
                using(var d=NetworkDialog())d.ShowDialog(this);
            }finally{
                managerVisible=false;
            }
        }

        Form NetworkDialog(){
            var d=Dialog("Norain  ·  管理多个网络",724,500);
            var heading=Txt(d,"我的网络",24,15,172,42,23,true);
            var summary=Txt(d,"正在读取本机网络…",25,57,670,30,14,false,Muted);
            var list=Grid(d,24,100,676,206,"本地网络|184","节点状态|119","本机名称|141","虚拟 IP|123","身份|80");
            list.Name="Networks";
            var detail=Txt(d,"",25,311,669,43,13,false,Muted);
            var alias=Input(d,24,397,322,36);
            alias.Name="Alias";alias.MaxLength=32;
            var section=Txt(d,"添加网络",24,359,630,32,15,true);
            var hint=Txt(d,"",25,442,674,34,13,false,Muted);
            var archiveHint=Txt(d,"归档保留本机身份和成员记录，不会退出网络。恢复后可从“我的网络”打开。\n永久删除将清除这份归档中的身份和授权，已收发的文件仍保留。",25,391,674,49,14,false,Muted);
            archiveHint.Visible=false;
            var add=Btn(d,"添加并打开",356,397,128,()=>{},true);
            var adapter=Btn(d,"共享网卡",572,397,126,()=>{});
            adapter.Name="SharedAdapter";
            var toggle=Btn(d,"已归档网络",215,20,122,()=>{});
            var refresh=Btn(d,"刷新",347,20,77,()=>{});
            var change=Btn(d,"移除并归档",434,20,128,()=>{});
            var open=Btn(d,"打开网络",572,20,126,()=>{},true);
            toggle.Name="BrowseArchives";refresh.Name="RefreshNetworks";
            change.Name="ArchiveNetwork";open.Name="OpenNetwork";
            bool waiting=false,archived=false;
            Func<NetworkEntry> selected=()=>list.SelectedItems.Count==1?(NetworkEntry)list.SelectedItems[0].Tag:null;
            Action describe=()=>{
                if(waiting)return;
                var item=selected();
                change.Enabled=item!=null&&item.CanChange(host.NetworkName);
                open.Enabled=archived?change.Enabled:item!=null&&String.IsNullOrEmpty(item.error)&&
                    (item.state!="dissolved"||item.name==host.NetworkName);
                open.Text=archived?"恢复到列表":item==null?"打开网络":item.name==host.NetworkName?"返回当前网络":
                    item.state=="dissolved"?"已解散":item.online?"打开管理窗口":item.state=="revoked"?"重新申请加入":"启动并打开";
                detail.ForeColor=item!=null&&!String.IsNullOrEmpty(item.error)?Red:Muted;
                if(item==null){
                    detail.Text=archived?(list.Items.Count==0?"暂无归档网络。":"请选择要恢复或永久删除的归档。"):
                        "双击打开网络。子网络停机后，可从其他窗口将它移除并归档。";
                    return;
                }
                if(!String.IsNullOrEmpty(item.error)){detail.Text=item.error;return;}
                if(archived){
                    detail.Text=item.Label+"    ·    "+item.Role+"\n"+
                        (String.IsNullOrEmpty(item.device_id)?"尚未创建设备身份。":"设备指纹  "+item.device_id);
                    return;
                }
                string tip=item.name=="default"?"主网络始终保留，无法归档。":
                    item.name==host.NetworkName?"要归档当前网络，请先退出并停止节点，再从其他网络窗口操作。":
                    item.online?"请先退出并停止该节点，再将它移除并归档。":"可移除并归档，稍后可在“已归档网络”中恢复。";
                detail.Text=tip+"\n"+(item.state=="dissolved"?"网络已解散，原邀请失效。可添加独立网络以重新建网或申请加入。":
                    item.state=="revoked"?"本机已退出或被移除。打开后可重新申请，或导入有邀请权限的成员签发的新版邀请。":
                    item.shared?"全员共管。每位成员都可邀请成员、移除其他成员或解散网络。":
                    "可让多个网络共用一张网卡，也可为各网络单独设置应用代理。");
            };
            Action<bool> loading=value=>{
                waiting=value;
                toggle.Enabled=adapter.Enabled=add.Enabled=refresh.Enabled=list.Enabled=alias.Enabled=!value;
                if(value)open.Enabled=change.Enabled=false;
                else describe();
            };
            Action<Exception> failure=e=>{
                if(d.IsDisposed)return;
                loading(false);detail.ForeColor=Red;detail.Text=e.Message;
            };
            Func<bool,string,Task> load=async(showArchive,selectName)=>{
                loading(true);
                try{
                    var entries=await host.Networks(showArchive);
                    if(d.IsDisposed)return;
                    archived=showArchive;
                    heading.Text=archived?"已归档网络":"我的网络";
                    toggle.Text=archived?"我的网络":"已归档网络";
                    change.Text=archived?"永久删除":"移除并归档";
                    change.ForeColor=archived?Red:Accent;
                    section.Text=archived?"关于本机归档":"添加网络";
                    hint.Text=archived?"恢复时保留原名称，已有同名网络时不会覆盖。":"名称仅在本机显示。打开其他网络不会切换系统网卡，原网络会继续运行。";
                    alias.Visible=add.Visible=adapter.Visible=!archived;archiveHint.Visible=archived;
                    list.BeginUpdate();
                    list.Items.Clear();
                    foreach(var entry in entries){
                        bool here=!archived&&entry.name==host.NetworkName;
                        string label=entry.name=="default"?"主网络  ·  default":entry.name;
                        string status=archived?"已归档":here?"当前窗口":entry.online?"运行中":"已停止";
                        var row=new ListViewItem(new[]{label,status,entry.device??"",entry.ip??"",entry.Role}){
                            Name=entry.name,Tag=entry,ForeColor=here?Accent:Ink,BackColor=here?Pale:Color.White
                        };
                        list.Items.Add(row);
                        if(selectName!=null?entry.name==selectName:here)row.Selected=true;
                    }
                    list.EndUpdate();
                    if(list.SelectedItems.Count>0)list.SelectedItems[0].EnsureVisible();
                    summary.Text=archived?"共 "+entries.Length+" 个本机归档    ·    归档网络不会自动启动":
                        "共 "+entries.Length+" 个网络    ·    "+entries.Count(n=>n.online)+" 个运行中    ·    当前为 "+host.NetworkLabel;
                    loading(false);
                }catch(Exception e){failure(e);}
            };
            Func<string,Task> apply=async action=>{
                if(waiting)return;
                var item=selected();
                if(item==null||!item.CanChange(host.NetworkName))return;
                string target="“"+item.Label+"”";
                string question=action=="archive"?"从本机列表移除并归档 "+target+"？\n\n保留身份、授权和文件记录。此操作不会退出或解散网络，也不会影响其他成员。":
                    action=="restore"?"将 "+target+" 恢复到“我的网络”？\n\n保留原身份和设置，恢复后不会自动启动。":
                    "永久删除归档 "+target+"？\n\n将清除这份归档中的设备私钥、成员表、授权、偏好和传输记录，保留已收发的文件。此操作无法撤销。"+
                    (item.state=="member"?"\n\n此操作只删除本机身份，不会同时申请退出。请先恢复并退出，或由有权管理的成员移除你的成员资格。":"")+
                    (item.state=="owner"?"\n\n这是建网者身份。若仍有其他成员，请先恢复，再转移所有权或解散网络。":"")+
                    (String.IsNullOrEmpty(item.device_id)?"":"\n\n设备指纹\n"+item.device_id);
                if(MessageBox.Show(d,question,"Norain  ·  "+item.Role,MessageBoxButtons.OKCancel,
                    action=="delete"?MessageBoxIcon.Warning:MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)!=DialogResult.OK)return;
                loading(true);
                try{
                    var report=await host.ChangeNetwork(action,item);
                    if(d.IsDisposed)return;
                    if(action=="delete"){
                        var last=report.Trim().Split('\n').Last().Trim();
                        MessageBox.Show(d,last,"Norain  ·  已删除本机归档",MessageBoxButtons.OK,MessageBoxIcon.Information);
                    }
                    await load(action=="delete",action=="restore"?item.name:null);
                }catch(Exception e){failure(e);}
            };
            Func<bool,Task> launch=async create=>{
                if(waiting)return;
                if(archived){if(!create)await apply("restore");return;}
                var item=selected();
                if(!create&&(item==null||!open.Enabled))return;
                var name=create?alias.Text.Trim():item.name;
                if(!create&&name==host.NetworkName){d.Close();return;}
                loading(true);
                try{
                    if(create){
                        if(name=="")throw new IOException("请填写本地网络名称，可使用中文、英文字母、数字、下划线和短横线。");
                        await host.AddNetwork(name);
                    }
                    if(d.IsDisposed)return;
                    await host.OpenNetwork(name);
                    if(!d.IsDisposed)d.Close();
                }catch(Exception e){failure(e);}
            };
            list.SelectedIndexChanged+=(s,e)=>describe();
            list.DoubleClick+=async(s,e)=>await launch(false);
            open.Click+=async(s,e)=>await launch(false);
            add.Click+=async(s,e)=>await launch(true);
            adapter.Click+=async(s,e)=>{
                if(waiting||archived)return;
                loading(true);
                try{
                    var entries=await host.Networks();
                    if(d.IsDisposed)return;
                    using(var panel=SharedAdapterDialog(entries))panel.ShowDialog(d);
                    if(!d.IsDisposed)await load(false,null);
                }catch(Exception ex){failure(ex);}
            };
            change.Click+=async(s,e)=>await apply(archived?"delete":"archive");
            toggle.Click+=async(s,e)=>await load(!archived,null);
            refresh.Click+=async(s,e)=>await load(archived,selected()==null?null:selected().name);
            alias.KeyDown+=async(s,e)=>{if(e.KeyCode==Keys.Enter){e.SuppressKeyPress=true;await launch(true);}};
            d.Shown+=async(s,e)=>{
                int available=list.ClientSize.Width-SystemInformation.VerticalScrollBarWidth-4;
                var weights=new[]{26,17,21,22,14};
                for(int i=0;i<weights.Length;i++)list.Columns[i].Width=available*weights[i]/100;
                list.SmallImageList.ImageSize=new Size(1,Math.Min(255,Math.Max(24,(int)(list.Font.Size*2.5))));
                await load(false,null);
            };
            return d;
        }
    }
}
