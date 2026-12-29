using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace Norain {
    sealed partial class Shell {
        [DllImport("user32.dll")] static extern uint GetDpiForWindow(IntPtr handle);
        [StructLayout(LayoutKind.Sequential)] struct WinRect {public int Left,Top,Right,Bottom;}
        readonly Dictionary<Control,Rectangle> design=new Dictionary<Control,Rectangle>();
        readonly Dictionary<Control,Font> fonts=new Dictionary<Control,Font>();
        readonly Dictionary<string,Font> scaledFonts=new Dictionary<string,Font>();
        float dpi=1,applied;
        bool initialized,arranging;
        Panel rail;
        void SizeDialog(Form d,int w,int h){
            var work=Screen.FromHandle(Handle).WorkingArea;
            float f=Math.Min(dpi,Math.Min((work.Width-40f)/w,(work.Height-74f)/h));
            Func<float,int> scale=n=>(int)Math.Round(n*f,MidpointRounding.AwayFromZero);
            d.SuspendLayout();
            d.ClientSize=new Size(scale(w),scale(h));
            foreach(Control c in d.Controls){
                var r=c.Bounds;
                c.Font=Face(scale(c.Font.Size),c.Font.Bold);
                if(c is ComboBox)((ComboBox)c).ItemHeight=scale(24);
                c.SetBounds(scale(r.X),scale(r.Y),scale(r.Width),scale(r.Height));
            }
            d.Location=new Point(Math.Max(work.Left,Math.Min(work.Right-d.Width,Left+(Width-d.Width)/2)),
                                 Math.Max(work.Top,Math.Min(work.Bottom-d.Height,Top+(Height-d.Height)/2)));
            d.ResumeLayout();
        }
        int Px(double x){return (int)Math.Round(x*dpi,MidpointRounding.AwayFromZero);}
        void Remember(Control parent){
            foreach(Control c in parent.Controls){
                c.Anchor=AnchorStyles.Top|AnchorStyles.Left;
                design[c]=c.Bounds;
                fonts[c]=c.Font;
                Remember(c);
            }
        }
        float ScreenScale(){
            try{return Math.Max(1f,GetDpiForWindow(Handle)/96f);}
            catch(EntryPointNotFoundException){using(var g=CreateGraphics())return g.DpiX/96f;}
        }
        protected override void OnLoad(EventArgs e){
            base.OnLoad(e);
            Remember(this);
            dpi=ScreenScale();
            var work=Screen.FromHandle(Handle).WorkingArea;
            MinimumSize=Size.Empty;
            ClientSize=new Size(Math.Min(Px(1160),work.Width-48),Math.Min(Px(752),work.Height-Px(64)));
            Bounds=new Rectangle(work.Left+(work.Width-Width)/2,work.Top+(work.Height-Height)/2,Width,Height);
            initialized=true;Arrange();
        }
        protected override void OnResize(EventArgs e){
            base.OnResize(e);
            if(initialized&&WindowState!=FormWindowState.Minimized)Arrange();
        }
        protected override void WndProc(ref Message m){
            // A direct WM_CLOSE may arrive without a preceding SC_CLOSE.
            // A tray quit or TUN restart still has to reach FormClosing.
            if(m.Msg==0x0010&&tray!=null&&!quitting&&!RequestTun&&!closing&&!host.Ended){
                Hide();m.Result=IntPtr.Zero;return;
            }
            if(m.Msg==0x02E0&&initialized){
                var r=(WinRect)Marshal.PtrToStructure(m.LParam,typeof(WinRect));
                dpi=(m.WParam.ToInt64()&65535)/96f;
                MinimumSize=Size.Empty;
                Bounds=Rectangle.FromLTRB(r.Left,r.Top,r.Right,r.Bottom);
                Arrange();m.Result=IntPtr.Zero;return;
            }
            base.WndProc(ref m);
        }
        Font DisplayFont(int px,bool bold){
            string id=px+"-"+bold;
            Font scaled;
            if(!scaledFonts.TryGetValue(id,out scaled))scaledFonts[id]=scaled=Face(px,bold);
            return scaled;
        }
        void RescaleFonts(){
            if(applied==dpi)return;
            applied=dpi;
            foreach(var pair in fonts){
                var c=pair.Key;var f=pair.Value;
                c.Font=DisplayFont(Px(f.Size),f.Bold);
                var combo=c as ComboBox;
                if(combo!=null){combo.ItemHeight=Px(24);combo.DropDownHeight=Px(210);}
                var grid=c as ListView;
                if(grid!=null&&grid.SmallImageList!=null)grid.SmallImageList.ImageSize=new Size(1,Math.Min(255,Px(35)));
            }
        }
        void Put(Control c,double x,double y,double w,double h){
            c.SetBounds(Px(x),Px(y),Math.Max(1,Px(x+w)-Px(x)),Math.Max(1,Px(y+h)-Px(y)));
        }
        // Positions are derived from the original 96-DPI layout every time.
        // Resizing back and forth never multiplies an already rounded value.
        void Fit(Control box,int x,int y,int w,int extra=0){
            var basis=design[box];Put(box,x,y,w,basis.Height+extra);
            double sx=(double)w/basis.Width;
            foreach(Control c in box.Controls){
                var r=design[c];
                double left=r.X*sx,width=r.Width*sx;
                int top=r.Y,h=r.Height;
                if(c is ListView){h+=extra;}
                else if(extra>0&&top>=195)top+=extra;
                if(box==jobs.Parent||box==peers.Parent){
                    if(c is ListView||c is ProgressBar||r.Width>=760){left=20;width=w-40;}
                    if(box==peers.Parent&&c is Label&&r.Y==14)width=w-200;
                    if(c is Button){
                        left=r.X>550?w-(basis.Width-r.X):r.X;width=r.Width;
                        if(w<680&&box==jobs.Parent){
                            int[] pos={22,153,249,352,660},start={14,122,190,258,356},end={115,183,251,349,488};
                            int i=Array.IndexOf(pos,r.X);
                            if(i>=0){left=start[i]*w/505.0;width=(end[i]-start[i])*w/505.0;}
                        }
                    }
                }
                if(box==nodeName.Parent&&r.Y==14)width=180;
                if(box==sources.Parent&&w<790){
                    if(c==sources){left=20;top=100;width=w-40;h=77;}
                    else if(c==to){left=122;top=54;width=w-143;}
                    else if(r.Y==57){left=20;width=96;}
                    else if(c is Button){
                        var i=Array.IndexOf(new[]{254,375,506,684},r.X);
                        int[] pos={17,131,258,343,491};
                        left=pos[i]*w/508.0;width=(pos[i+1]-pos[i]-7)*w/508.0;top=188;
                    }else if(r.Y==123){left=22;top=228;width=w-44;h=32;}
                    else{left=22;width=w-44;}
                }
                if(box is DevicePanel){
                    bool below=w<840;
                    int graphWidth=Math.Min(480,w/2);
                    if(c is Topology){
                        if(box.Parent==welcome){c.Visible=!below;if(below)continue;}
                        left=below?12:w-graphWidth-12;
                        width=below?w-24:graphWidth;
                        top=below?154:6;h=box==device.Parent?160:136;
                    }else{
                        left=22;width=below?w-44:w-graphWidth-40;
                    }
                }
                Put(c,left,top,width,h);
                var grid=c as ListView;
                if(grid!=null){
                    int[] weights=grid==jobs?new[]{23,11,13,12,25,16}:new[]{18,18,18,15,16,15};
                    int available=grid.Width-SystemInformation.VerticalScrollBarWidth-4;
                    for(int i=0;i<weights.Length;i++)grid.Columns[i].Width=Math.Max(Px(i==0?95:74),available*weights[i]/100);
                }
            }
            box.Invalidate();
        }
        void Arrange(){
            if(arranging||!initialized||ClientSize.Width<100||ClientSize.Height<100)return;
            arranging=true;SuspendLayout();
            try{
                var work=Screen.FromHandle(Handle).WorkingArea;
                MinimumSize=new Size(Math.Min(work.Width,Px(710)),Math.Min(work.Height,Px(465)));
                RescaleFonts();
                int W=(int)(ClientSize.Width/dpi),H=(int)(ClientSize.Height/dpi);
                bool compact=W<1122,shortScreen=H<690;
                int rw=compact?151:204,pad=compact?15:28;
                int pageY=shortScreen?69:94,pageH=H-pageY-(shortScreen?39:55);
                int content=Math.Min(1360,W-rw-2*pad);
                int pageX=rw+(W-rw-content)/2;
                Put(rail,0,0,rw,H);
                foreach(Control c in rail.Controls){
                    var r=design[c];
                    if(c==health||r.Y==676){
                        int fromBottom=c==health?82:50;
                        Put(c,compact?12:24,H-fromBottom,rw-(compact?18:32),r.Height);
                    }else if(c==networkSwitcher){
                        Put(c,compact?6:14,shortScreen?55:84,rw-(compact?12:28),shortScreen?34:40);
                    }else if(c is Button){
                        int i=Array.IndexOf(nav,c);
                        Put(c,compact?6:14,(shortScreen?96:138)+i*55,rw-(compact?12:28),48);
                    }else if(c is PictureBox)Put(c,compact?12:24,shortScreen?12:28,compact?29:35,compact?29:35);
                    else if(r.Y==25){
                        c.Font=DisplayFont(Px(compact?20:26),true);
                        Put(c,compact?45:69,shortScreen?4:20,rw-(compact?46:72),46);
                    }
                    else{c.Visible=!shortScreen;Put(c,compact?12:26,104,rw-26,22);}
                }
                Put(title,pageX,shortScreen?7:18,180,52);
                Put(chip,pageX+180,shortScreen?14:25,content-181,40);
                Put(waiting,pageX,H-(shortScreen?39:52),content,4);
                Put(message,pageX,H-(shortScreen?36:47),content,31);
                var scrolls=pages.Select(p=>-p.AutoScrollPosition.Y).ToArray();
                foreach(var p in pages){
                    p.SuspendLayout();p.AutoScrollPosition=Point.Empty;
                    Put(p,pageX,pageY,content,pageH);
                }
                int width=content-((pageH<578||content<852)?22:4);
                bool stack=width<840;
                int extra=Math.Max(0,pageH-578);
                Put(welcome,0,0,width,stack?965:560);
                int graphExtra=stack?150:0;
                Put(network,0,0,width,574+Math.Max(graphExtra,extra));
                foreach(Control c in welcome.Controls){
                    var r=design[c];
                    if(!(c is Card))Fit(c,0,0,width);
                    else if(stack)Fit(c,0,r.X==0?164:562,width);
                    else{
                        int split=(width-18)*52/100;
                        Fit(c,r.X==0?0:split+18,166,r.X==0?split:width-split-18);
                    }
                }
                foreach(Control c in network.Controls){
                    if(c is Card)Fit(c,0,design[c].Y+graphExtra,width,Math.Max(0,extra-graphExtra));
                    else Fit(c,0,0,width,graphExtra);
                }
                int half=(width-16)*55/100;
                Fit(exit.Parent,0,0,stack?width:half);
                Fit(nodeName.Parent,stack?0:half+16,stack?580:0,stack?width:width-half-16);
                int offset=width<790?56:0;
                Fit(startSettings,0,0,width); Fit(linkSettings,0,342,width); Fit(sources.Parent,0,0,width,offset);
                Fit(versionSettings,0,630,width);
                Fit(jobs.Parent,0,228+offset,width,Math.Max(0,extra-offset));
                for(int i=0;i<tabs.Length;i++){
                    pages[i].ResumeLayout(true);pages[i].AutoScrollPosition=new Point(0,scrolls[i]);
                }
                Invalidate(true);
            }finally{ResumeLayout(true);arranging=false;}
        }
    }
}
