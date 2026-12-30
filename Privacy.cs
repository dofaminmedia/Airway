using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Diagnostics;
using System.Threading.Tasks;
using System.Threading;
using System.Web.Script.Serialization;
using Map=System.Collections.Generic.Dictionary<string,object>;
partial class Airway{
 static bool recovering,verified,checking;
 static int epoch,failures;
 static Node targetNode;
 static DateTime nextHealth;
 static string secureConfig(Node n){
 var ob=new Map(n.o);
 if(!n.x)ob["server"]=n.endpoint??ob["server"];
 var rules=new System.Collections.Generic.List<object>();
 if(n.x)rules.Add(new{process_name=new[]{"xray.exe"},outbound="direct"});
 rules.Add(new{port=53,action="hijack-dns"});
 rules.Add(new{ip_is_private=true,outbound="direct"});mediaRules(rules,true);
 return json(new{log=new{level="warn"},
 dns=new{servers=new[]{new{type="https",tag="secure",server="1.1.1.1",detour="vpn",tls=new{enabled=true,server_name="cloudflare-dns.com"}}},final="secure"},
 inbounds=new[]{new{type="tun",interface_name="Airway",address=new[]{"172.28.91.1/30","fd45:17:91::1/126"},auto_route=true,strict_route=false,stack="mixed",mtu=1400}},
 outbounds=new object[]{ob,new{type="direct",tag="direct"}},
 route=new{auto_detect_interface=true,rules=rules,final="vpn"}});
 }
 static async Task<Node> prepare(Node original){
 var n=parse(original.link);var host=new Uri(n.link).IdnHost.Trim('[',']');
 IPAddress ip;if(!IPAddress.TryParse(host,out ip)){
 var task=Dns.GetHostAddressesAsync(host);if(await Task.WhenAny(task,Task.Delay(3200))!=task)return null;
 ip=(await task).OrderBy(a=>a.AddressFamily==AddressFamily.InterNetwork?0:1).FirstOrDefault();}
 if(ip==null)return null;n.endpoint=ip.ToString();if(!n.x)n.o["server"]=n.endpoint;return n;}
 static bool viaTun(string destination,string local){
 try{var ip=IPAddress.Parse(destination);using(var u=new UdpClient(ip.AddressFamily)){u.Connect(ip,443);return ((IPEndPoint)u.Client.LocalEndPoint).Address.Equals(IPAddress.Parse(local));}}catch{return false;}}
 static bool httpOK(string uri){
 try{var req=(HttpWebRequest)WebRequest.Create(uri);req.Proxy=null;req.KeepAlive=false;req.AllowAutoRedirect=false;req.Timeout=2600;req.ReadWriteTimeout=2600;
 using(var r=(HttpWebResponse)req.GetResponse())return (int)r.StatusCode==204;}catch{return false;}}
 static bool healthy(){
 if(!viaTun("1.1.1.1","172.28.91.1"))return false;
 return httpOK("https://www.gstatic.com/generate_204")||httpOK("https://cp.cloudflare.com/generate_204");}
 static void privacyUI(){
 get<Button>("Inspect").Visibility=data.privacy?Visibility.Visible:Visibility.Collapsed;get<Button>("Power").ToolTip="Подключить или отключить";get<Button>("Privacy").Background=data.privacy?Brushes.Maroon:Brushes.Transparent;
 if(!data.privacy)return;
 get<Button>("Tun").Background=Brushes.Transparent;
 label("Mode","PRIVACY   /   БЕЗ БЛОКИРОВКИ");
 if(recovering){
 label("Status","Без VPN · переподключение");get<Button>("Action").Content="Отменить повтор";get<Button>("Power").IsEnabled=get<Button>("Action").IsEnabled=true;
 get<Button>("Power").ToolTip="Остановить переподключение";}
 else if(vpn!=null){label("Status",verified?"Privacy · TUN активен":"Privacy · проверка связи");}
 else if(!busy)label("Status","Privacy · VPN отключён");
 get<Button>("Inspect").IsEnabled=vpn!=null&&verified&&!checking;
 }
 static void privacyMode(bool enabled){
 data.privacy=enabled;proxy=false;get<Button>("Power").ToolTip="Подключить или отключить";save();
 info(enabled?"TUN с учётом исключений приложений. При сбое доступ напрямую раскрывает IP. Нажми щит для подключения.":"Обычный TUN. Правила приложений восстановлены.");}
 static void startPrivacy(Node n){
 targetNode=n;verified=false;checking=false;epoch++;
 if(n.x)bridge=run(xconfig(n),false,true);
 vpn=run(secureConfig(n));since=DateTime.UtcNow;nextHealth=since.AddSeconds(2);ticker.Start();
 info("Проверяю маршрут и HTTPS. При сбое разрешён выход напрямую.");}
 static async void monitor(){
 if(checking||DateTime.UtcNow<nextHealth)return;
 int id=epoch;checking=true;
 bool ok=await Task.Run(()=>healthy());if(id!=epoch||closing)return;
 checking=false;
 if(!ok){recover();return;}
 bool first=!verified;verified=true;failures=0;nextHealth=DateTime.UtcNow.AddSeconds(15);if(!first)return;refresh();
 info("Маршрут IPv4 через TUN подтверждён. При потере связи возможен выход без VPN.");}
 static async void recover(){
 if(recovering||closing)return;
 var n=targetNode;stop();int id=epoch;
 if(n==null||++failures>3){info("VPN отключён. Автоповтор остановлен. Возможен прямой доступ.");return;}
 recovering=busy=true;refresh();info("Связь с VPN потеряна. Трафик может идти напрямую. Щит отменяет повтор.");
 for(int i=0;i<3;i++){
 await Task.Delay(new[]{2000,6000,15000}[i]);if(id!=epoch||closing)return;
 try{
 var fresh=await prepare(n);if(id!=epoch||closing)return;
 if(fresh==null)continue;long result=await Task.Run(()=>probe(fresh));
 if(id!=epoch||closing)return;if(result<=0)continue;
 recovering=busy=false;try{startPrivacy(fresh);}catch{stop();info("Не удалось запустить TUN. Возможен прямой доступ.");}refresh();return;
 }catch{if(id!=epoch||closing)return;}
 }
 if(id==epoch){stop();info("Сервер недоступен. VPN отключён. Выбери другой сервер.");}}
 static async void inspect(){
 if(vpn==null||!data.privacy||!verified||checking)return;
 int id=epoch;get<Button>("Inspect").IsEnabled=false;
 string summary=await Task.Run(()=>{
 bool v4=viaTun("1.1.1.1","172.28.91.1"),v6=viaTun("2606:4700:4700::1111","fd45:17:91::1");string ip="не получен";
 try{var r=(HttpWebRequest)WebRequest.Create("https://www.cloudflare.com/cdn-cgi/trace");r.Proxy=null;r.AllowAutoRedirect=false;r.Timeout=4000;r.ReadWriteTimeout=3000;
 using(var resp=r.GetResponse())using(var sr=new StreamReader(resp.GetResponseStream())){string line;while((line=sr.ReadLine())!=null){IPAddress a;if(line.StartsWith("ip=")&&IPAddress.TryParse(line.Substring(3),out a))ip=a.ToString();}}}catch{}
 return "Внешний IP по данным Cloudflare: "+ip+"\nIPv4: "+(v4?"TUN":"не подтверждён")+"\nIPv6: "+(v6?"TUN":"нет маршрута или вне TUN")+"\n\nПроверены маршруты к двум адресам. Это не тест всех утечек. DNS порта 53 внутри TUN направляется через DoH. WebRTC зависит от браузера.";});
 if(id!=epoch||closing)return;refresh();MessageBox.Show(w,summary,"Privacy · диагностика");}
 static int recoveryTest(){
 data.privacy=true;var app=new Application();init();w.WindowStartupLocation=WindowStartupLocation.Manual;w.Left=-9000;w.Top=-9000;w.ShowInTaskbar=false;
 var t=new System.Windows.Threading.DispatcherTimer{Interval=TimeSpan.FromMilliseconds(175)};int i=0;
 t.Tick+=(sender,e)=>{i++;
 if(i==1){if(!get<Button>("Privacy").IsEnabled||!get<FrameworkElement>("Modes").IsEnabled)Environment.Exit(63);targetNode=parse("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:1?security=tls#test");recover();}
 if(i==2){if(!recovering||!busy||!get<Button>("Power").IsEnabled)Environment.Exit(61);toggle();}
 if(i==16){if(vpn!=null||busy||recovering||ticker.IsEnabled)Environment.Exit(62);t.Stop();w.Close();}
 };t.Start();app.Run(w);return 0;}
 static void privacyInit(){
 on("Privacy",()=>privacyMode(true));on("Inspect",inspect);
 }
}



