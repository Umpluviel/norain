#if UITEST
using System;
using System.IO;
using System.Drawing;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
using System.Windows.Forms;
namespace Norain {
    sealed partial class Shell {
        void VerifyTopology(string dir){
            var actual=state.Peers;
            var sample=Enumerable.Range(1,8).Select(i=>new Peer{
                Name="Member-"+i,IP="10.66.0."+(10+i),Path=i%3==1?"direct":i%3==2?"TURN@sample":"unreachable"
            }).ToArray();
            try{
                topology.ResetPeers(sample);
                Rows(peers,sample.Select(p=>new ListViewItem(p.Name){Name=p.IP}).ToArray());
                topology.CheckGroups();
                using(var b=new Bitmap(topology.Width,topology.Height)){
                    topology.DrawToBitmap(b,topology.ClientRectangle);
                    b.Save(Path.Combine(dir,"simulated-paths.png"),System.Drawing.Imaging.ImageFormat.Png);
                }
            }finally{topology.ResetPeers(actual);UpdateNetwork();}
        }
        [DllImport("user32.dll")] static extern IntPtr GetWindowDpiAwarenessContext(IntPtr window);
        [DllImport("user32.dll")] static extern bool AreDpiAwarenessContextsEqual(IntPtr a,IntPtr b);
        void VerifySizes(string dir,string tag){
            var work=Screen.FromHandle(Handle);
            uint native=GetDpiForWindow(Handle);
            if(!AreDpiAwarenessContextsEqual(GetWindowDpiAwarenessContext(Handle),new IntPtr(-4))||native!=dpi*96)
                throw new Exception("PerMonitorV2 is inactive");
            var report=Path.Combine(dir,tag+"-dpi.txt");
            File.WriteAllText(report,"PerMonitorV2 DPI="+native+" screen="+work.Bounds+" work="+work.WorkingArea+" client="+ClientSize+Environment.NewLine);
            var original=ClientSize;
            foreach(var sample in new[]{new[]{1366,768,100},new[]{1280,720,125},new[]{1920,1080,150},new[]{2560,1440,175},new[]{3840,2160,200},new[]{1920,1080,125},new[]{740,540,100}}){
                MinimumSize=Size.Empty;
                dpi=sample[2]/100f;
                ClientSize=new Size(sample[0]-32,sample[1]-100);
                Arrange();
                if(title.Font.Size!=Px(26)||send.Font.Size!=Px(14))throw new Exception("Incorrect text size");
                for(int i=0;i<3;i++){
                    Tab(i);
                    var page=pages[i];page.PerformLayout();
                    if(page.HorizontalScroll.Visible)throw new Exception("Horizontal overflow: "+tabs[i]+" "+ClientSize+" "+page.DisplayRectangle+" "+page.ClientSize);
                    foreach(Control card in page.Controls){
                        if(!card.Visible)continue;
                        if(card.Right>page.ClientSize.Width)throw new Exception("Card overflow: "+tabs[i]+" "+ClientSize);
                        foreach(Control c in card.Controls)if(c.Right>card.Width||c.Bottom>card.Height)
                            throw new Exception("Control overflow: "+c.Text+" "+ClientSize);
                    }
                    if((i==2&&sample[0]==1280)||(i==0&&sample[0]==740)){
                        using(var b=new Bitmap(ClientSize.Width,ClientSize.Height)){
                            using(var g=Graphics.FromImage(b))g.Clear(BackColor);
                            foreach(Control c in Controls)if(c.Visible)c.DrawToBitmap(b,c.Bounds);
                            b.Save(Path.Combine(dir,"native-"+tag+"-compact"+i+".png"),System.Drawing.Imaging.ImageFormat.Png);
                        }
                    }
                }
                File.AppendAllText(report,"PASS simulated "+string.Join(" ",sample)+" client="+ClientSize+Environment.NewLine);
            }
            dpi=native/96f;
            ClientSize=original;Arrange();
            if(title.Font.Size!=Px(26)||send.Font.Size!=Px(14))throw new Exception("DPI roundtrip failed");
        }
        async Task CapturePages(){
            string dir=AppDomain.CurrentDomain.BaseDirectory;
            bool connected=Environment.GetEnvironmentVariable("NORAIN_UI_CONNECTED")=="1";
            string tag=connected?"connected":"first";
            try{
                for(int i=0;connected&&i<30&&(state==null||state.Exits.Length==0);i++){await Task.Delay(500);await RefreshState();}
                if(connected&&(state==null||state.Exits.Length==0))throw new Exception("Missing exit");
                if(!connected&&state!=null)throw new Exception("Unexpected profile");
                if(connected){
                    if(exit.SelectedIndex<0||mode.SelectedIndex!=0||iface.Items.Count==0)throw new Exception("Unexpected defaults");
                    if(state.Peers.Length!=1||state.Peers[0].Path=="unreachable")throw new Exception("Expected connected peers");
                    var file=Path.Combine(host.Folder,"message.txt");
                    File.WriteAllText(file,"Norain native test");
                    var closeRequest=Message.Create(Handle,0x0010,IntPtr.Zero,IntPtr.Zero);
                    WndProc(ref closeRequest);
                    if(Visible||closing||!tray.Visible)throw new Exception("Close did not minimize to tray");
                    await host.Request(new{Action="send",Peer="Atlas",Paths=new[]{file}});
                    for(int n=0;n<80;n++){
                        await Task.Delay(250);await RefreshState();
                        if(state.Jobs.Length==1&&state.Jobs[0].State=="completed")break;
                    }
                    if(state.Jobs.Length!=1||state.Jobs[0].State!="completed")throw new Exception("Transfer failed");
                    if(Visible||host.Ended)throw new Exception("Transfer left tray mode");
                    using(var duplicate=new DesktopSession(host.Folder)){
                        if(duplicate.First)throw new Exception("Duplicate desktop");
                        for(int wait=0;wait<40&&!Visible;wait++)await Task.Delay(50);
                        if(!Visible||closing)throw new Exception("Failed to restore from tray");
                    }
                    if(jobs.Items.Count>0)jobs.Items[0].Selected=true;
                }
                for(int i=0;i<3;i++){
                    nav[i].PerformClick();
                    if(i==0&&connected)topology.TestSelect();
                    if(i==1){
                        Preview();
                        for(int n=0;n<30&&!prediction.Text.Contains("国内域名表");n++)await Task.Delay(80);
                        if(!prediction.Text.Contains("国内域名表"))throw new Exception("Preview failed: "+prediction.Text);
                    }
                    await Task.Delay(650);
                    using(var image=new Bitmap(ClientSize.Width,ClientSize.Height)){
                       using(var g=Graphics.FromImage(image))g.Clear(BackColor);
                       foreach(Control c in Controls)if(c.Visible)c.DrawToBitmap(image,c.Bounds);
                       image.Save(Path.Combine(dir,"native-"+tag+"-"+i+".png"),System.Drawing.Imaging.ImageFormat.Png);
                    }
                    if(i==0&&connected)VerifyTopology(dir);
                }
                VerifySizes(dir,tag);
                File.WriteAllText(Path.Combine(dir,tag+".result"),"PASS");
            }catch(Exception ex){File.WriteAllText(Path.Combine(dir,tag+".result"),ex.ToString());}
            Quit();
        }
    }
}
#endif
