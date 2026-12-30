using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;

namespace Norain {
    sealed class AdapterMapping {
        internal NetworkEntry entry;
        internal int slot;
        internal string IP {get{return "198.19."+slot+"."+entry.ip.Substring("10.66.0.".Length);}}

        internal static AdapterMapping[] Choices(NetworkEntry[] entries){
            var choices=new List<AdapterMapping>();
            var used=new HashSet<int>(entries.Select(e=>e.slot).Where(n=>n>0));
            int next=1;
            foreach(var e in entries){
                if(e.state!="owner"&&e.state!="member")continue;
                if(!String.IsNullOrEmpty(e.slot_error)){
                    if(CanMap(e))throw new InvalidDataException(e.slot_error);
                    continue;
                }
                int n=e.slot;
                // Older catalogs did not store slots. Count offline rows too.
                if(n==0){
                    while(used.Contains(next))next++;
                    n=next++;
                }
                if(!CanMap(e))continue;
                if(n<1||n>254)throw new InvalidDataException("没有可用的共享网卡编号。");
                choices.Add(new AdapterMapping{entry=e,slot=n});
            }
            return choices.ToArray();
        }

        internal static bool CanMap(NetworkEntry e){
            int suffix;
            return e.online&&String.IsNullOrEmpty(e.error)&&(e.state=="owner"||e.state=="member")&&
                e.ip!=null&&e.ip.StartsWith("10.66.0.",StringComparison.Ordinal)&&
                Int32.TryParse(e.ip.Substring(8),NumberStyles.None,CultureInfo.InvariantCulture,out suffix)&&
                suffix>=1&&suffix<=254&&e.device_id!=null&&e.device_id.Length==64;
        }
    }

    public sealed partial class Host {
        internal string[] AdapterArgs(AdapterMapping[] maps,string nonce,int parent){
            if(maps.Length==0||maps.Length>16||maps.Select(m=>m.slot).Distinct().Count()!=maps.Length||
               maps.Select(m=>m.entry.name).Distinct().Count()!=maps.Length)
                throw new ArgumentException("请选择 1 至 16 个网络，各网络的网段编号必须不同。");
            var args=new List<string>{"-dir",NetworkRoot,"networks","tun"};
            foreach(var map in maps){
                if(!AdapterMapping.CanMap(map.entry)||map.slot<1||map.slot>254)
                    throw new ArgumentException("网络身份或网段编号无效，请刷新后重试。");
                args.Add("-map");
                args.Add(map.entry.name+"="+map.slot.ToString(CultureInfo.InvariantCulture)+"@"+map.entry.device_id+"@"+map.entry.ip);
            }
            args.AddRange(new[]{"-apply","-until",nonce,"-parent",parent.ToString(CultureInfo.InvariantCulture)});
            return args.ToArray();
        }
        internal Process LaunchAdapter(AdapterMapping[] maps,string nonce){
#if UITEST
            throw new InvalidOperationException("测试窗口不能创建真实网卡。");
#else
            if(disposed||networkCLI==null)throw new InvalidOperationException("本机控制器尚未就绪。");
            int pid;
            using(var parent=Process.GetCurrentProcess())pid=parent.Id;
            var args=AdapterArgs(maps,nonce,pid);
            // Verify again immediately before elevation and keep the runtime
            // files read-locked while the user is considering the UAC prompt.
            var folder=Path.GetDirectoryName(networkCLI);
            var driver=Path.Combine(folder,"wintun.dll");
            using(File.OpenRead(networkCLI))
            using(File.OpenRead(driver)){
                var embedded=Assembly.GetExecutingAssembly().GetManifestResourceNames();
                if(!embedded.Contains("norain3.exe."+Digest(networkCLI))||!embedded.Contains("wintun.dll."+Digest(driver)))
                    throw new InvalidDataException("共享网卡组件校验失败，请重新打开桌面版。");
                return Process.Start(new ProcessStartInfo(networkCLI,String.Join(" ",args.Select(Arg))){
                    WorkingDirectory=folder,UseShellExecute=true,Verb="runas",WindowStyle=ProcessWindowStyle.Hidden
                });
            }
#endif
        }
    }

    sealed partial class Shell {
        // Retain the stop event across dialog closes. Only the original window
        // signals its own session. The core also watches the parent process.
        AdapterSession adapterSession;
        // The adapter can outlive any one core. Inspect its live connection
        // event separately from the OS address, which may remain assigned.
        sealed class AdapterSignals : IDisposable {
            readonly Dictionary<int,EventWaitHandle> states=new Dictionary<int,EventWaitHandle>();
            internal AdapterSignals(string nonce,IEnumerable<int> slots){
                try{
                    foreach(int slot in slots){
                        bool created;
                        var key=@"Local\Norain3.MultiLink."+nonce+"."+slot.ToString(CultureInfo.InvariantCulture);
                        var signal=new EventWaitHandle(false,EventResetMode.ManualReset,key,out created);
                        if(!created){signal.Dispose();throw new IOException("网段状态已被占用，请重新启用共享网卡。");}
                        states.Add(slot,signal);
                    }
                }catch{Dispose();throw;}
            }
            internal bool Active(int slot){return states[slot].WaitOne(0);}
            public void Dispose(){foreach(var signal in states.Values)signal.Dispose();states.Clear();}
        }
        sealed class AdapterSession : IDisposable {
            internal readonly AdapterMapping[] maps;
            internal readonly AdapterSignals links;
            readonly EventWaitHandle stop;
            readonly Process process;
            internal bool stopping;
            internal bool Ended {get{return process.WaitForExit(0);}}
            internal AdapterSession(Host host,AdapterMapping[] selected){
                maps=selected;
                string nonce=Guid.NewGuid().ToString("N");
                bool created;
                stop=new EventWaitHandle(false,EventResetMode.ManualReset,@"Local\Norain3.MultiStop."+nonce,out created);
                try{
                    if(!created)throw new IOException("共享网卡会话冲突，请重试。");
                    links=new AdapterSignals(nonce,maps.Select(m=>m.slot));
                    process=host.LaunchAdapter(maps,nonce);
                    if(process==null)throw new IOException("共享网卡未能启动。");
                }catch{if(links!=null)links.Dispose();stop.Dispose();throw;}
            }
            internal void Stop(){stop.Set();stopping=true;}
            public void Dispose(){links.Dispose();stop.Dispose();process.Dispose();}
        }
        AdapterSession CurrentAdapter(){
            if(adapterSession!=null&&adapterSession.Ended){
                adapterSession.Dispose();
                adapterSession=null;
            }
            return adapterSession;
        }
        Form SharedAdapterDialog(NetworkEntry[] entries){return new AdapterPanel(this,entries).dialog;}
        sealed class AdapterPanel {
            internal readonly Form dialog;
            readonly Shell shell;
            readonly ListView list;
            readonly NumericUpDown number;
            readonly Label detail,status,choice;
            readonly Button start,stop;
            readonly System.Windows.Forms.Timer timer=new System.Windows.Forms.Timer{Interval=1300};
            string statusError;
            bool changing,occupied;
            internal AdapterPanel(Shell owner,NetworkEntry[] entries){
                shell=owner;
                dialog=owner.Dialog("Norain  ·  共享网卡",740,518);
                Txt(dialog,"共享网卡",24,15,202,42,23,true);
                status=Txt(dialog,"未启用",245,19,470,35,14,true,Accent);
                status.TextAlign=ContentAlignment.MiddleRight;
                Txt(dialog,"勾选已运行的网络，在同一张网卡上为每个网络分配不同的地址。最多选择 16 个网络。",25,58,690,26,14,false,Muted);
                list=Grid(dialog,24,99,692,202,"网络|164","原虚拟 IP|125","网段编号|95","本机访问地址|158","网卡连接|108");
                list.Name="AdapterNetworks";list.CheckBoxes=true;
                choice=Txt(dialog,"选中一行可修改网段编号",25,313,384,34,14,true);
                number=Add(dialog,new NumericUpDown{Minimum=1,Maximum=254,Value=1,AutoSize=false,
                    Font=Face(16),ForeColor=Ink,BorderStyle=BorderStyle.FixedSingle,AccessibleName="网段编号"},416,314,85,33);
                number.Name="AdapterSlot";
                Txt(dialog,"编号范围 1 至 254",513,313,197,34,14,false,Muted);
                detail=Txt(dialog,"",25,357,687,28,14,false,Muted);
                Txt(dialog,"成员地址末段保持不变。关闭此面板后继续共享，彻底退出发起共享的窗口时停止。",25,387,690,29,14,false,Muted);
                start=Btn(dialog,"启用共享网卡",24,455,148,Start,true);
                stop=Btn(dialog,"停止共享",182,455,117,Stop);
                start.Name="StartAdapter";stop.Name="StopAdapter";stop.Enabled=false;
                dialog.CancelButton=Btn(dialog,"关闭",608,455,108,dialog.Close);
                var current=shell.CurrentAdapter();
                var choices=current==null?AdapterMapping.Choices(entries):current.maps;
                foreach(var map in choices){
                    var entry=map.entry;
                    var row=new ListViewItem(new[]{entry.Label,entry.ip,map.slot.ToString(),map.IP,"—"}){Name=entry.name,Tag=map};
                    list.Items.Add(row);
                    row.Checked=current!=null;
                }
                timer.Tick+=(s,e)=>Refresh();
                dialog.Disposed+=(s,e)=>timer.Dispose();
                list.ItemChecked+=(s,e)=>Update();
                list.SelectedIndexChanged+=(s,e)=>{
                    var row=Selected;
                    if(row!=null)number.Value=((AdapterMapping)row.Tag).slot;
                    Update();
                };
                number.ValueChanged+=(s,e)=>{
                    var row=Selected;
                    if(row==null)return;
                    var map=(AdapterMapping)row.Tag;
                    map.slot=(int)number.Value;
                    row.SubItems[2].Text=map.slot.ToString();
                    row.SubItems[3].Text=map.IP;
                    Update();
                };
                dialog.Load+=(s,e)=>{
                    int width=list.ClientSize.Width-SystemInformation.VerticalScrollBarWidth-4;
                    int[] weights={25,19,15,25,16};
                    for(int i=0;i<weights.Length;i++)list.Columns[i].Width=width*weights[i]/100;
                    list.SmallImageList.ImageSize=new Size(1,Math.Min(255,(int)(list.Font.Size*2.5)));
                    if(list.Items.Count>0)list.Items[0].Selected=true;
                    Refresh();timer.Start();
                };
            }
            ListViewItem Selected {get{return list.SelectedItems.Count==0?null:list.SelectedItems[0];}}
            AdapterMapping[] Mappings {
                get{return list.CheckedItems.Cast<ListViewItem>().Select(r=>(AdapterMapping)r.Tag).ToArray();}
            }
            void Start(){
                if(changing||!start.Enabled||shell.CurrentAdapter()!=null)return;
                var maps=Mappings;
                string lines=String.Join("\n",maps.Select(m=>m.entry.Label+"    "+m.entry.ip+"   →   "+m.IP));
                if(MessageBox.Show(dialog,"将请求管理员权限，创建共享网卡并记住以下网段编号。离线或归档期间仍会保留编号。\n\n"+lines+
                    "\n\n其他成员可能访问本机监听的服务，请先核对防火墙。共享网卡不接管默认路由、系统代理或 DNS，不能与单网络系统网卡同时使用。继续？",
                    "Norain  ·  启用共享网卡",MessageBoxButtons.OKCancel,MessageBoxIcon.Warning,
                    MessageBoxDefaultButton.Button2)!=DialogResult.OK)return;
                try{
                    changing=true;Update();
                    shell.adapterSession=new AdapterSession(shell.host,maps);
                    statusError=null;
                }catch(Exception ex){statusError=ex.Message;}
                finally{changing=false;Refresh();}
            }
            void Stop(){
                var current=shell.CurrentAdapter();
                foreach(ListViewItem row in list.Items)row.SubItems[4].Text="—";
                if(current==null||current.stopping)return;
                if(MessageBox.Show(dialog,"停止共享将断开所有通过此网卡建立的连接。各网络节点会继续运行。确认停止？",
                    "Norain  ·  停止共享网卡",MessageBoxButtons.OKCancel,MessageBoxIcon.Warning,
                    MessageBoxDefaultButton.Button2)!=DialogResult.OK)return;
                try{current.Stop();statusError=null;}catch(Exception ex){statusError=ex.Message;}
                Refresh();
            }
            void Refresh(){
                if(changing||dialog.IsDisposed)return;
                var current=shell.CurrentAdapter();
                status.ForeColor=current==null?Muted:Accent;
                status.Text=statusError??(current==null?"未启用":current.stopping?"正在停止…":"正在配置网卡…");
#if !UITEST
                try{
                    occupied=current==null&&SystemAdapterBusy();
                    if(occupied)status.Text="请先停止已启用的系统网卡或共享网卡";
                    var nic=NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(n=>
                        n.Name.Equals("norain-multi",StringComparison.OrdinalIgnoreCase));
                    if(nic!=null){
                        var addresses=nic.GetIPProperties().UnicastAddresses.Select(a=>a.Address.ToString()).ToArray();
                        if(current==null){occupied=true;status.Text="网卡已被占用，请在启动共享的窗口中管理";}
                        else if(!current.stopping){
                            int connected=0;
                            foreach(var map in current.maps){
                                bool hasAddress=addresses.Contains(map.IP);
                                bool up=hasAddress&&current.links.Active(map.slot);
                                if(up)connected++;
                                var row=list.Items.Cast<ListViewItem>().First(r=>r.Tag==map);
                                row.SubItems[4].Text=up?"已接入":hasAddress?"未连接":"配置中";
                            }
                            status.Text="已接入 "+connected+" / "+current.maps.Length+" 个网络";
                            if(connected!=current.maps.Length){status.ForeColor=Red;status.Text+="    ·    持续未连接请停止共享后重新启用";}
                        }
                    }
                }catch(NetworkInformationException){status.Text="无法读取网卡状态，请检查系统网络设置。";}
#endif
                if(statusError!=null)status.ForeColor=Red;
                Update();
            }
            void Update(){
                var maps=Mappings;
                var row=Selected;
                var session=shell.adapterSession;
                bool editable=!changing&&session==null;
                bool duplicate=maps.Select(m=>m.slot).Distinct().Count()!=maps.Length;
                list.Enabled=editable;
                start.Enabled=editable&&!occupied&&maps.Length>0&&maps.Length<=16&&!duplicate;
                stop.Enabled=!changing&&session!=null&&!session.stopping;
                number.Enabled=editable&&row!=null;
                choice.Text=row==null?"选中一行可修改网段编号":"网段编号    ·    "+row.Text;
                detail.ForeColor=duplicate||maps.Length>16?Red:Muted;
                detail.Text=maps.Length>16?"最多可勾选 16 个网络。":duplicate?"已勾选的网络需要不同的网段编号，请选中对应行修改。":
                    list.Items.Count==0?"没有可选网络，请先在用户态打开已加入的网络。":
                    row==null?"请选择网络。":"例如，访问该网络的 10.66.0.42 时，请用 198.19."+number.Value+".42。";
            }
        }
    }
}
