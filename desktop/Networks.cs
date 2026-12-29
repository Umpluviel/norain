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
        public string name,state,device,ip,error,owner_id;
        public bool online,managed;
        internal string Role {
            get {
                if(!String.IsNullOrEmpty(error))return "需检查";
                switch(state){
                    case "owner":return "建网者";
                    case "member":return "成员";
                    case "pending":return "待邀请";
                    case "revoked":return "已退出";
                    case "empty":return "未入网";
                    default:return "未确认";
                }
            }
        }
        internal string Label {get{return name=="default"?"主网络 (default)":name;}}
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
        internal async Task<NetworkEntry[]> Networks(){
            var text=await Catalog("list","-json");
            var entries=new JavaScriptSerializer{MaxJsonLength=16*1024*1024}.Deserialize<NetworkEntry[]>(text);
            if(entries==null||!entries.Any(n=>n.name=="default"))throw new IOException("缺少主网络信息。");
            return entries;
        }
        internal Task AddNetwork(string alias){return Catalog("add",alias);}
        internal async Task OpenNetwork(string alias){
            var live=(await Networks()).SingleOrDefault(n=>n.name==alias);
            if(live==null)throw new IOException("选中的网络已不存在，请刷新。");
            if(!String.IsNullOrEmpty(live.error))throw new IOException(live.error);
            if(disposed)throw new ObjectDisposedException("Norain");
            var folder=alias=="default"?NetworkRoot:Path.Combine(NetworkRoot,"networks",alias);
            var tokens=new[]{"-dir",folder};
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
            try{
                EventWaitHandle handle;
                if(!EventWaitHandle.TryOpenExisting(@"Global\Norain3.SystemTunnel",out handle))return true;
                handle.Dispose();
            }catch(UnauthorizedAccessException){}
            Note("系统网卡已由其他网络使用。请先在该网络中停止网卡，再启用当前网络。",true);
            return false;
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
            Txt(d,"我的网络",24,15,380,42,23,true);
            var summary=Txt(d,"正在读取本机网络…",25,57,670,30,14,false,Muted);
            var list=Grid(d,24,100,676,206,"本地网络|184","节点状态|119","本机名称|141","虚拟 IP|123","身份|80");
            list.Name="Networks";
            var detail=Txt(d,"",25,311,669,43,13,false,Muted);
            var alias=Input(d,24,397,322,36);
            alias.Name="Alias";alias.MaxLength=32;
            Txt(d,"添加网络",24,359,260,32,15,true);
            Txt(d,"名称仅在本机显示。新窗口可创建网络或申请加入，原网络会继续运行。",25,442,674,34,13,false,Muted);
            var add=Btn(d,"添加并打开",356,397,128,()=>{},true);
            var open=Btn(d,"打开网络",572,20,126,()=>{},true);
            var refresh=Btn(d,"刷新",483,20,80,()=>{});
            bool waiting=false;
            Func<NetworkEntry> selected=()=>list.SelectedItems.Count==1?(NetworkEntry)list.SelectedItems[0].Tag:null;
            Action describe=()=>{
                if(waiting)return;
                var item=selected();
                open.Enabled=item!=null&&String.IsNullOrEmpty(item.error);
                open.Text=item==null?"打开网络":item.name==host.NetworkName?"返回当前网络":item.online?"打开管理窗口":"启动并打开";
                detail.ForeColor=item!=null&&!String.IsNullOrEmpty(item.error)?Red:Muted;
                detail.Text=item==null?"双击网络可切换或启动。":
                    !String.IsNullOrEmpty(item.error)?item.error:
                    item.Label+"    ·    "+(item.online&&item.name!=host.NetworkName?"已在运行，打开时不重复启动。":"独立保存成员、授权和传输记录。")+
                    "\n同一时间仅一个网络可接管系统网卡与代理，其他网络可继续在用户态运行。";
            };
            Action<bool> loading=value=>{
                waiting=value;
                add.Enabled=refresh.Enabled=list.Enabled=alias.Enabled=!value;
                open.Enabled=!value&&selected()!=null;
            };
            Func<Task> load=async()=>{
                if(waiting)return;
                var current=selected();
                loading(true);
                try{
                    var entries=await host.Networks();
                    if(d.IsDisposed)return;
                    list.BeginUpdate();
                    list.Items.Clear();
                    foreach(var entry in entries){
                        bool here=entry.name==host.NetworkName;
                        string label=entry.name=="default"?"主网络  ·  default":entry.name;
                        string status=here?"当前窗口":entry.online?"运行中":"已停止";
                        var row=new ListViewItem(new[]{label,status,entry.device??"",entry.ip??"",entry.Role}){
                            Name=entry.name,Tag=entry,ForeColor=here?Accent:Ink,BackColor=here?Pale:Color.White
                        };
                        list.Items.Add(row);
                        if(current!=null?entry.name==current.name:here)row.Selected=true;
                    }
                    list.EndUpdate();
                    summary.Text="共 "+entries.Length+" 个网络    ·    "+entries.Count(n=>n.online)+" 个运行中    ·    当前为 "+host.NetworkLabel;
                    loading(false);describe();
                }catch(Exception e){
                    if(d.IsDisposed)return;
                    loading(false);detail.ForeColor=Red;detail.Text=e.Message;
                }
            };
            Func<bool,Task> launch=async create=>{
                if(waiting)return;
                var item=selected();
                if(!create&&item==null)return;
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
                }catch(Exception e){
                    if(d.IsDisposed)return;
                    loading(false);detail.ForeColor=Red;detail.Text=e.Message;
                }
            };
            list.SelectedIndexChanged+=(s,e)=>describe();
            list.DoubleClick+=async(s,e)=>await launch(false);
            open.Click+=async(s,e)=>await launch(false);
            add.Click+=async(s,e)=>await launch(true);
            refresh.Click+=async(s,e)=>await load();
            alias.KeyDown+=async(s,e)=>{if(e.KeyCode==Keys.Enter){e.SuppressKeyPress=true;await launch(true);}};
            d.Shown+=async(s,e)=>{
                int available=list.ClientSize.Width-SystemInformation.VerticalScrollBarWidth-4;
                var weights=new[]{26,17,21,22,14};
                for(int i=0;i<weights.Length;i++)list.Columns[i].Width=available*weights[i]/100;
                list.SmallImageList.ImageSize=new Size(1,Math.Min(255,Math.Max(24,(int)(list.Font.Size*2.5))));
                await load();
            };
            return d;
        }
    }
}
