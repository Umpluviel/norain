using System;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Linq;
using System.Windows.Forms;

namespace Norain {
    sealed partial class Shell {
        sealed class DevicePanel : Panel {
            public DevicePanel(){DoubleBuffered=true;ResizeRedraw=true;}
            protected override void OnPaintBackground(PaintEventArgs e){
                var g=e.Graphics;
                int d=Math.Min(Math.Min(Width,Height),(int)(32*g.DpiX/96));
                if(d<=0)return;
                g.Clear(Parent.BackColor);
                g.SmoothingMode=SmoothingMode.AntiAlias;
                using(var path=new GraphicsPath())
                using(var fill=new SolidBrush(BackColor)){
                    path.AddArc(0,0,d,d,180,90);
                    path.AddArc(Width-d,0,d,d,270,90);
                    path.AddArc(Width-d,Height-d,d,d,0,90);
                    path.AddArc(0,Height-d,d,d,90,90);
                    path.CloseFigure();
                    g.FillPath(fill,path);
                }
            }
        }

        // A local view of the current node's paths. Never infer links between remote peers.
        sealed class Topology : Control {
            readonly Shell owner;
            readonly ToolTip hint=new ToolTip{InitialDelay=180,ReshowDelay=100};
            Peer[] nodes=new Peer[0];
            int hover=-1;
            int P(double n){return owner.Px(n);}
            public Topology(Shell shell){
                owner=shell;DoubleBuffered=true;ResizeRedraw=true;TabStop=false;
                BackColor=Sea;AccessibleName="本机与网络成员的连接状态";
            }
            protected override void Dispose(bool disposing){if(disposing)hint.Dispose();base.Dispose(disposing);}
            public void ResetPeers(Peer[] next){
                next=next??new Peer[0];
                bool changed=next.Length!=nodes.Length;
                for(int i=0;!changed&&i<nodes.Length;i++){
                    var a=nodes[i];var b=next[i];
                    changed=a.IP!=b.IP||a.Name!=b.Name||a.Path!=b.Path||a.Control!=b.Control;
                }
                nodes=next;
                if(changed){Hover(-1);Invalidate();}
            }
            int Selected{
                get{
                    if(nodes.Length==0||owner.peers.SelectedItems.Count==0)return -1;
                    return Array.FindIndex(nodes,p=>p.IP==owner.peers.SelectedItems[0].Name);
                }
            }
            // Groups of six follow the selected row, so all members are reachable from the list.
            int StartIndex{get{return Math.Max(0,Selected)/6*6;}}
            Point Position(int slot,int count){
                int row=slot/2,rows=(count+(slot%2==0?1:0))/2;
                double offset=row-(rows-1)/2.0;
                int dx=P(103-Math.Abs(offset)*17);
                return new Point(Width/2+(slot%2==0?-dx:dx),Height/2+P(offset*50));
            }
            int LabelY(Point v){return v.Y+(v.Y<Height/2?-P(27):P(7));}
            Rectangle HitArea(Point v){return new Rectangle(v.X-P(50),Math.Min(v.Y-P(13),LabelY(v)),P(100),P(41));}
            int Hit(Point pos){
                int start=StartIndex,count=Math.Min(6,nodes.Length-start);
                for(int i=0;i<count;i++)if(HitArea(Position(i,count)).Contains(pos))return start+i;
                return -1;
            }
            void Hover(int index){
                if(hover==index)return;
                hover=index;Cursor=index<0?Cursors.Default:Cursors.Hand;
                var n=index<0?null:nodes[index];
                hint.SetToolTip(this,n==null?"":n.Name+"   "+n.IP+"\n"+n.Route+"   ·   控制通道"+(n.Control?"已连接":"未连接")+"\n单击选择成员，双击查看诊断");
                Invalidate();
            }
            protected override void OnMouseMove(MouseEventArgs e){base.OnMouseMove(e);Hover(Hit(e.Location));}
            protected override void OnMouseLeave(EventArgs e){base.OnMouseLeave(e);Hover(-1);}
            protected override void OnMouseDown(MouseEventArgs e){
                base.OnMouseDown(e);
                if(e.Button!=MouseButtons.Left)return;
                int i=Hit(e.Location);if(i<0)return;
                var item=owner.peers.Items[nodes[i].IP];if(item==null)return;
                item.Selected=true;item.Focused=true;item.EnsureVisible();
                if(e.Clicks==2)owner.PeerDetail();
            }
            static void Disk(Graphics g,Color color,Point p,int r){
                using(var brush=new SolidBrush(color))g.FillEllipse(brush,p.X-r,p.Y-r,2*r,2*r);
            }
            protected override void OnPaint(PaintEventArgs e){
                base.OnPaint(e);
                var g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;
                var center=new Point(Width/2,Height/2);
                int x=center.X,y=center.Y;
                using(var rings=new Pen(Color.FromArgb(32,139,224,201),Math.Max(1,P(1)))){
                    foreach(int r in new[]{P(59),P(106),P(152)})g.DrawEllipse(rings,x-r,y-r,r*2,r*2);
                }
                int start=StartIndex,count=Math.Min(6,nodes.Length-start),selected=Selected;
                for(int j=0;j<count;j++){
                    int i=start+j;
                    var p=nodes[i];var at=Position(j,count);
                    bool offline=p.Path=="unreachable",relay=p.Path.StartsWith("TURN",StringComparison.Ordinal);
                    bool active=i==hover||i==selected;
                    Color ink=offline?Color.FromArgb(167,189,190):relay?Color.FromArgb(255,208,127):Color.FromArgb(139,233,202);
                    if(!offline)using(var link=new Pen(ink,P(active?2:1.3))){
                        if(relay)link.DashStyle=DashStyle.Dash;
                        g.DrawLine(link,center,at);
                    }
                    Disk(g,Color.FromArgb(active?96:40,ink),at,P(active?11:7));
                    Disk(g,ink,at,P(active?6:5));
                    if(offline)Disk(g,Sea,at,P(active?4:3));
                    var rect=new Rectangle(at.X-P(51),LabelY(at),P(102),P(20));
                    TextRenderer.DrawText(g,p.Name,owner.DisplayFont(P(12),active),rect,active?ink:Color.White,
                        TextFormatFlags.HorizontalCenter|TextFormatFlags.SingleLine|TextFormatFlags.NoPrefix|TextFormatFlags.EndEllipsis);
                }
                Disk(g,Color.FromArgb(52,106,98),center,P(22));
                Disk(g,Color.FromArgb(155,234,210),center,P(18));
                using(var stroke=new Pen(Color.FromArgb(23,86,75),P(2.4))){
                    stroke.LineJoin=LineJoin.Round;stroke.StartCap=stroke.EndCap=LineCap.Round;
                    g.DrawLines(stroke,new[]{new Point(x-P(7),y+P(6)),new Point(x-P(7),y-P(6)),
                        new Point(x+P(7),y+P(6)),new Point(x+P(7),y-P(6))});
                }
                if(nodes.Length>6)
                    TextRenderer.DrawText(g,(start/6+1)+" / "+((nodes.Length+5)/6),owner.DisplayFont(P(11),false),
                        new Rectangle(0,y+P(27),Width,P(22)),Mint,TextFormatFlags.HorizontalCenter);
            }
#if UITEST
            public void CheckGroups(){
                for(int i=0;i<8;i++){
                    owner.peers.Items[i].Selected=true;
                    if(Selected!=i||Hit(Position(i%6,i<6?6:2))!=i)throw new Exception("Incorrect topology group");
                }
                owner.peers.Items[7].Selected=false;
            }
            public void TestSelect(){
                if(nodes.Length!=1)throw new Exception("Missing topology peer");
                var p=Position(0,1);
                OnMouseDown(new MouseEventArgs(MouseButtons.Left,1,p.X,p.Y,0));
                if(Selected!=0)throw new Exception("Member selection failed");
                owner.peers.SelectedItems[0].Selected=false;
            }
#endif
        }
    }
}
