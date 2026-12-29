using System;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace Norain {
    // One desktop per Windows login session and configuration directory.
    sealed class DesktopSession : IDisposable {
        readonly EventWaitHandle wake;
        RegisteredWaitHandle listener;
        public readonly bool First;
        public DesktopSession(string folder){
            string path=Path.GetFullPath(folder).TrimEnd('\\','/').ToUpperInvariant();
            string key;
            using(var hash=SHA256.Create())key=BitConverter.ToString(hash.ComputeHash(Encoding.UTF8.GetBytes(path)));
            wake=new EventWaitHandle(false,EventResetMode.AutoReset,@"Local\Norain3.Show."+key,out First);
            if(!First)wake.Set();
        }
        public void Listen(Shell window){
            listener=ThreadPool.RegisterWaitForSingleObject(wake,(o,timedOut)=>{
                try{window.BeginInvoke(new Action(window.RestoreWindow));}
                catch(InvalidOperationException){} // Window disposed during shutdown.
            },null,Timeout.Infinite,false);
        }
        public void Dispose(){
            if(listener!=null)listener.Unregister(null);
            wake.Dispose();
        }
    }

    sealed partial class Shell {
        NotifyIcon tray;
        bool quitting;
        string pendingFiles="";
        internal void RestoreWindow(){
            if(closing||IsDisposed)return;
            if(!Visible)Show();
            if(WindowState==FormWindowState.Minimized)WindowState=FormWindowState.Normal;
            Activate();
        }
        void Quit(){
            quitting=true;
            Close();
        }
        void SetUpTray(){
            var menu=new ContextMenuStrip();
            menu.Items.Add("打开 "+host.NetworkLabel,null,(s,e)=>RestoreWindow());
            menu.Items.Add("管理多个网络",null,(s,e)=>{RestoreWindow();if(networkSwitcher.Enabled)ManageNetworks();});
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(host.Attach?"退出管理窗口（保留已有节点）":"退出并停止节点",null,(s,e)=>Quit());
            tray=new NotifyIcon{Icon=Icon,Text="Norain · "+host.NetworkLabel,ContextMenuStrip=menu,Visible=true};
            tray.MouseDoubleClick+=(s,e)=>{if(e.Button==MouseButtons.Left)RestoreWindow();};
            tray.BalloonTipClicked+=(s,e)=>{RestoreWindow();Tab(2);};
            FormClosing+=(s,e)=>{
                if(e.CloseReason==CloseReason.UserClosing&&!quitting&&!RequestTun&&!host.Ended){
                    e.Cancel=true;
                    Hide();
                    return;
                }
                closing=true;
                timer.Stop();
            };
            FormClosed+=(s,e)=>{
                tray.Visible=false;
                tray.Dispose();menu.Dispose();timer.Dispose();
            };
        }
        void UpdateTray(){
            string text="Norain · "+host.NetworkLabel+" · "+(state==null?"等待入网":state.IP+" · "+
                state.Peers.Count(p=>p.Path!="unreachable")+"/"+state.Peers.Length+" 个对端可用");
            if(text.Length>63)text=text.Substring(0,62)+"…";
            if(tray.Text!=text)tray.Text=text;
            var jobsWaiting=state==null?new Job[0]:state.Jobs.Where(j=>j.CanAccept).ToArray();
            string ids=string.Join(",",jobsWaiting.Select(j=>j.ID));
            if(!Visible&&ids!=""&&ids!=pendingFiles)
                tray.ShowBalloonTip(5000,"Norain 文件互传 · "+host.NetworkLabel,"有 "+jobsWaiting.Length+" 个文件请求等待确认，点击查看。",ToolTipIcon.Info);
            pendingFiles=ids;
        }
    }
}
