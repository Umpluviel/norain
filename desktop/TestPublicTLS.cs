#if UITEST
using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace Norain {
    sealed partial class Shell {
        // No order, hook, subscriber, or listener is created during this test.
        void TestPublicTLS(){
            using(var d=PublicTLSDialog()){
                d.Show(this);
                var issue=d.Controls["TLSIssue"];
                var challenge=(ComboBox)d.Controls["TLSChallenge"];
                var hook=d.Controls["TLSDNSHook"];
                if(issue.Enabled||hook.Enabled||d.Controls["TLSRenew"].Enabled||challenge.Items.Count!=3)
                    throw new Exception("New profile must not allow a certificate order without consent");
                challenge.SelectedIndex=2;
                if(!hook.Enabled)throw new Exception("Missing DNS validation settings");
                challenge.SelectedIndex=0;
                if(hook.Enabled)throw new Exception("Unrelated challenge retained the DNS hook");
                d.Controls["TLSHost"].Text="vpn.example.org";
                d.Controls["TLSBind"].Text="192.0.2.12";
                ((CheckBox)d.Controls["TLSConsent"]).Checked=true;
                if(!issue.Enabled)throw new Exception("Cannot request HTTPS after explicit consent");
                ((CheckBox)d.Controls["TLSConsent"]).Checked=false;
                if(issue.Enabled)throw new Exception("Certificate order remains enabled after consent was removed");
                CheckPublicLayout(d,"public-tls");
                d.Close();
            }
            using(var d=SubscriptionDialog(new[]{"Test subscriber"})){
                d.Show(this);
                if(!d.Controls["TLSExport"].Enabled||!d.Controls["TLSReissue"].Enabled)
                    throw new Exception("Missing subscription management actions");
                CheckPublicLayout(d,"subscriptions");
                d.Close();
            }
            var expiry=DateTimeOffset.UtcNow.AddDays(9);
            var status=new TLSStatus{Host="vpn.example.org",Managed=true,Active=true,DaysLeft=9,
                NotAfter=expiry.ToString("o"),LastError="Test renewal failed"};
            if(!CertificateDetails(status).Contains(expiry.ToLocalTime().ToString("yyyy-MM-dd"))||!CertificateDetails(status).Contains("Test renewal failed")||
               !CertificateDetails(status).Contains("9 天"))
                throw new Exception("Renewal status lost an error or expiry");
            status.NotAfter=DateTimeOffset.UtcNow.AddMinutes(-10).ToString("o");
            status.DaysLeft=0;
            if(!CertificateDetails(status).Contains("已过期"))throw new Exception("Expired certificate still shown as valid");
        }

        static void CheckPublicLayout(Form d,string file){
            foreach(Control c in d.Controls){
                if(!d.ClientRectangle.Contains(c.Bounds))throw new Exception("Control outside "+file+" "+c.Name);
                if(c is Button&&d.Controls.Cast<Control>().Any(x=>x!=c&&x.Bounds.IntersectsWith(c.Bounds)))
                    throw new Exception("Overlapping controls in "+file+" "+c.Text);
            }
            using(var image=new Bitmap(d.Width,d.Height)){
                d.DrawToBitmap(image,new Rectangle(Point.Empty,d.Size));
                image.Save(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,file+".png"),System.Drawing.Imaging.ImageFormat.Png);
            }
        }
    }
}
#endif
