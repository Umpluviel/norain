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
        CheckBox silentExit;
        ToolStripItem exitTray,stopTray;
        const string trayPreference="desktop-tray-exit";
        internal bool StopOnExit;
        void LoadTrayExit(){
            bool silent=host.Attach;
            if(!host.Attach){
                try{
                    var value=File.ReadAllText(Path.Combine(host.Folder,trayPreference));
                    if(value!="silent"&&value!="stop")throw new InvalidDataException("托盘退出偏好异常，默认停止节点。");
                    silent=value=="silent";
                }catch(FileNotFoundException){}catch(Exception ex){Note(ex.Message,true);}
            }
            silentExit.Checked=silent;
            silentExit.Enabled=!host.Attach;
            exitTray.Text=host.Attach?"退出管理窗口（保留已有节点）":silent?"退出界面，保留静默节点":"退出并停止节点";
            exitTray.Enabled=true;
            stopTray.Visible=silent&&!host.Attach;
        }
        void SaveTrayExit(){
            if(host.Attach||busy)return;
            try{
                ReconnectPreference.Write(host.Folder,trayPreference,silentExit.Checked?"stop":"silent",
                    File.Exists(Path.Combine(host.Folder,trayPreference)));
                LoadTrayExit();
                Note(silentExit.Checked?"退出托盘后节点将继续运行。再次打开桌面即可接回。":"退出托盘时将停止节点。");
            }catch(Exception ex){Note(ex.Message,true);}
        }
        async void ExitTray(bool silent){
            if(closing)return;
            if(busy){RestoreWindow();Note("请等待当前操作结束。");return;}
            if(host.Attach){Quit();return;}
            if(!silent){StopOnExit=true;Quit();return;}
            busy=true;WaitFor("正在切换为无界面运行…");
            try{
                var reply=await host.Request(new{Action="desktop-detach"});
                if(reply.Message!="silent")throw new IOException("节点未确认静默运行，已保留管理窗口。");
                if(!closing)Quit();
            }catch(Exception ex){if(!closing){RestoreWindow();Note(ex.Message,true);}}
            finally{busy=false;if(!closing)WaitFor(null);}
        }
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
            exitTray=menu.Items.Add("正在启动…",null,(s,e)=>ExitTray(silentExit.Checked));
            exitTray.Enabled=false;
            stopTray=menu.Items.Add("退出并停止节点",null,(s,e)=>ExitTray(false));
            stopTray.Visible=false;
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
