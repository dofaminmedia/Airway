using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Net;
using System.Net.Sockets;
using System.Windows;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Controls;
using System.Collections.Generic;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Threading.Tasks;
using System.Threading;
using System.Web;
using System.Web.Script.Serialization;
using System.Text.RegularExpressions;
using Map=System.Collections.Generic.Dictionary<string,object>;
partial class Airway{
 public class Data{public List<string> sites=new List<string>();public bool autoVideo=true,autoChat=true;public bool telegramDirect=true;public bool media=true;public string profile;public bool reduceMotion,privacy;public List<string> links=new List<string>();public List<string> apps=new List<string>();public Dictionary<string,string> installationIds=new Dictionary<string,string>();public int mode=0;public string dir=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Media");}
 static Data data=new Data();
 static string file=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Airway","settings.bin");
 static Window w;static bool busy,closing;static Process vpn;static DateTime checkedAt;
 static string json(object o){return new JavaScriptSerializer().Serialize(o);}
 static T get<T>(string name){return (T)w.FindName(name);}
 static ListBox list(string n){return get<ListBox>(n);}
 static TextBox box(string n){return get<TextBox>(n);}
 static void label(string n,string s){var el=get<TextBlock>(n);if(el.Text==s)return;el.Text=s;if(n=="Chosen")appear(el,4,170);}
 static void info(string s){label("Info",s);}
 static void on(string n,Action a){get<Button>(n).Click+=(s,e)=>{try{a();}catch{info("Не удалось выполнить действие. Проверь путь и разрешения.");}};}
 static void save(){try{Directory.CreateDirectory(Path.GetDirectoryName(file));File.WriteAllBytes(file,ProtectedData.Protect(Encoding.UTF8.GetBytes(json(data)),null,DataProtectionScope.CurrentUser));}catch{info("Ошибка сохранения настроек Windows.");}refresh();}
 static string[] titles={"Подключение","Маршрутизация","Импорт серверов","Сервисы"};
 static void page(int n){bool show=n==3;if(show)n=0;for(int i=0;i<5;i++){get<FrameworkElement>("P"+i).Visibility=i==n?Visibility.Visible:Visibility.Collapsed;get<Button>("N"+i).Background=i==n?new SolidColorBrush(Color.FromRgb(57,21,30)):Brushes.Transparent;get<Button>("N"+i).Foreground=i==n?Brushes.LightPink:Brushes.LightGray;}get<TextBlock>("TitleText").Visibility=n==0?Visibility.Collapsed:Visibility.Visible;label("TitleText",n==4?"Серверы":titles[n]);motionPage(n);if(show){var panel=get<FrameworkElement>("P3");panel.Visibility=Visibility.Visible;appear(panel,8,180);get<Button>("CloseServices").Focus();serviceStatus();}}
 class Node{public string link,name,endpoint;public long ms;public Map o; public bool x;}
 static Node parse(string raw){
 var u=new Uri(raw);if(u.Scheme!="vless"||u.Port<1||u.Host.Length==0)throw new Exception();
 var q=HttpUtility.ParseQueryString(u.Query);var sec=q["security"]??"none";var type=q["type"]??"tcp";
 if((q["encryption"]??"none")!="none")throw new Exception();
 var o=new Map{{"type","vless"},{"tag","vpn"},{"server",u.IdnHost.Trim('[',']')},{"server_port",u.Port},{"uuid",Guid.Parse(u.UserInfo).ToString()}};
 if(!string.IsNullOrEmpty(q["flow"]))o["flow"]=q["flow"];
 if(sec=="reality"||sec=="tls"){
 var tls=new Map{{"enabled",true},{"server_name",string.IsNullOrEmpty(q["sni"])?u.Host:q["sni"]},{"utls",new{enabled=true,fingerprint=string.IsNullOrEmpty(q["fp"])?"chrome":q["fp"]}}};
 if(sec=="reality"){if(string.IsNullOrEmpty(q["pbk"]))throw new Exception();tls["reality"]=new{enabled=true,public_key=q["pbk"],short_id=q["sid"]??""};}
 if(!string.IsNullOrEmpty(q["alpn"]))tls["alpn"]=q["alpn"].Split(',');
 o["tls"]=tls;}else if(sec!="none")throw new Exception();
 if(type=="ws")o["transport"]=new{type="ws",path=q["path"]??"/",headers=new{Host=q["host"]??u.Host}};
 else if(type=="grpc")o["transport"]=new{type="grpc",service_name=q["serviceName"]??""};
 else if(type=="xhttp"||type=="splithttp"){
 var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();int xp=((IPEndPoint)listener.LocalEndpoint).Port;listener.Stop();
 o=new Map{{"type","socks"},{"tag","vpn"},{"server","127.0.0.1"},{"server_port",xp},{"username","air"},{"password",Guid.NewGuid().ToString("N")}};}
 else if(type!="tcp"&&type!="raw")throw new Exception();
 if(sec=="none")throw new Exception();return new Node{link=raw,x=o["type"].ToString()=="socks",o=o,name=u.Fragment.Length>1?Uri.UnescapeDataString(u.Fragment.Substring(1)):u.Host};
 }
 static string config(Node n,int port,bool systemProxy=false){
 object inbound=port>0?(object)new{type="http",listen="127.0.0.1",listen_port=port}:new{type="tun",interface_name="Airway",address=new[]{"172.28.91.1/30","fd45:17:91::1/126"},auto_route=true,stack="mixed",mtu=1400};
 var rules=new List<object>();if(systemProxy)mediaRules(rules,false);if(port==0){
 if(n.x)rules.Add(new{process_name=new[]{"xray.exe"},outbound="direct"});rules.Add(new{ip_is_private=true,outbound="direct"});
 mediaRules(rules,true);if(data.mode!=0&&data.apps.Count>0)rules.Add(new{process_name=data.apps.ToArray(),outbound=data.mode==1?"vpn":"direct"});}
 return json(new{log=new{level="warn"},inbounds=new[]{inbound},outbounds=new object[]{n.o,new{type="direct",tag="direct"}},route=new{auto_detect_interface=port==0,rules=rules,final=port==0&&data.mode==1?"direct":"vpn"}});
 }
 static Process run(string cfg,bool test=false,bool x=false){
 var p=new Process();p.StartInfo=new ProcessStartInfo(Path.GetFullPath(x?"xray.exe":"sing-box.exe"),x?(test?"run -test -config stdin:":"run -config stdin:"):(test?"check":"run")+" -c stdin"){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardError=true,RedirectStandardOutput=true};
 p.Start();p.BeginErrorReadLine();p.BeginOutputReadLine();
 try{var b=Encoding.UTF8.GetBytes(cfg);p.StandardInput.BaseStream.Write(b,0,b.Length);p.StandardInput.Close();return p;}catch{kill(p);throw;}}
 static void kill(Process p){if(p==null)return;try{if(!p.HasExited){p.Kill();p.WaitForExit(1500);}}catch{}}
 static long probe(Node n){
 Process p=null,b=null;try{if(n.x)b=run(xconfig(n),false,true);var l=new TcpListener(IPAddress.Loopback,0);l.Start();int port=((IPEndPoint)l.LocalEndpoint).Port;l.Stop();p=run(config(n,port));
 for(int i=0;i<60;i++){if(p.HasExited||closing)return 0;try{using(var t=new TcpClient("127.0.0.1",port))break;}catch{Thread.Sleep(60);}}
 var r=(HttpWebRequest)WebRequest.Create("https://www.gstatic.com/generate_204");r.Proxy=new WebProxy("127.0.0.1",port);r.AllowAutoRedirect=false;r.Timeout=8500;r.KeepAlive=false;r.ConnectionGroupName=Guid.NewGuid().ToString();
 var clock=Stopwatch.StartNew();using(var resp=(HttpWebResponse)r.GetResponse())return (int)resp.StatusCode==204?Math.Max(1,clock.ElapsedMilliseconds):0;
 }catch{return 0;}finally{kill(p);kill(b);}}
 static void refresh(){
 var servers=list("Servers");var node=servers.SelectedItem as ListBoxItem;bool active=vpn!=null;
 label("Mode",new[]{"ВЕСЬ КОМПЬЮТЕР","ТОЛЬКО ВЫБРАННЫЕ","КРОМЕ ВЫБРАННЫХ"}[data.mode]);
 label("Status",active?"VPN запущен":busy?"Проверка…":"Отключено");label("Chosen",node==null?"Нет выбранного сервера":((Node)node.Tag).name);
 label("Count","Рабочие серверы   ·   "+servers.Items.Count);
 label("Saved","Сохранено профилей: "+data.links.Count);
 label("EmptyText",busy?"Проверяем доступность…":data.links.Count==0?"Добавь первый VLESS-сервер":"Нет подтверждённых серверов");
 get<StackPanel>("Empty").Visibility=servers.Items.Count==0?Visibility.Visible:Visibility.Collapsed;
 get<Button>("Action").Content=active?"Отключить":node!=null?"Подключить":data.links.Count>0?"Проверить":"Импортировать";
 foreach(string k in new[]{"Test","AppRules","P2","Servers","Add"})get<FrameworkElement>(k).IsEnabled=!busy&&!active;
 get<Button>("HomeTest").IsEnabled=!busy&&!active;get<Button>("Power").IsEnabled=get<Button>("Action").IsEnabled=!busy;
 label("Summary","Профилей: "+data.links.Count+"     /     Доступно: "+servers.Items.Count);
 if(proxy)label("Mode","СИСТЕМНЫЙ ПРОКСИ");
 foreach(string k in new[]{"HomeAdd","Paste","HomeTest","Tun","Proxy","Privacy"})get<FrameworkElement>(k).IsEnabled=!busy&&!active;
 get<Button>("Proxy").Background=proxy?Brushes.Maroon:Brushes.Transparent;get<Button>("Tun").Background=!proxy?Brushes.Maroon:Brushes.Transparent;
 motionRefresh(active);var shield=get<Button>("Power");shield.Tag=active?"on":"off";shield.Background=active?Brushes.Crimson:Brushes.IndianRed;shield.Foreground=active?Brushes.White:Brushes.LightCoral;
 privacyUI();splitUI();if(proxy&&!active){label("Up","↑  —");label("Down","↓  —");}else if(!active){label("Up","↑  0 Б/с");label("Down","↓  0 Б/с");}
 }
 static void row(Node n){
 var panel=new DockPanel();var ms=new TextBlock{Text=n.ms+" мс",Foreground=Brushes.LightPink};DockPanel.SetDock(ms,Dock.Right);panel.Children.Add(ms);panel.Children.Add(new TextBlock{Text="●    "+n.name,TextTrimming=TextTrimming.CharacterEllipsis});var entry=new ListBoxItem{Tag=n,Content=panel};list("Servers").Items.Add(entry);if(busy&&list("Servers").Items.Count<=9)appear(entry,7,190);}
 static CancellationTokenSource scan;
 static string batch(Node[] ns,int[] ports){
 bool x=ns[0].x;var ins=new List<object>();var outs=new List<object>();var rules=new List<object>();
 for(int i=0;i<ns.Length;i++){
 string tag="p"+i, dest="d"+i;
 if(x){
 ins.Add(new{tag=tag,listen="127.0.0.1",port=ports[i],protocol="http",settings=new{}});
 var ob=items((Map)new JavaScriptSerializer().DeserializeObject(xconfig(ns[i])),"outbounds").First();ob["tag"]=dest;outs.Add(ob);
 rules.Add(new{type="field",inboundTag=new[]{tag},outboundTag=dest});
 }else{
 ins.Add(new{type="http",tag=tag,listen="127.0.0.1",listen_port=ports[i]});
 var ob=new Map(ns[i].o);ob["tag"]=dest;outs.Add(ob);rules.Add(new{inbound=new[]{tag},outbound=dest});
 }}
 if(x)return json(new{log=new{loglevel="error"},inbounds=ins,outbounds=outs,routing=new{rules=rules}});
 return json(new{log=new{level="warn"},inbounds=ins,outbounds=outs,route=new{rules=rules}});
 }
 static async Task<long> request(int port,CancellationToken token){
 var r=(HttpWebRequest)WebRequest.Create("https://www.gstatic.com/generate_204");
 r.Proxy=new WebProxy("127.0.0.1",port);r.AllowAutoRedirect=false;r.KeepAlive=false;r.ConnectionGroupName=Guid.NewGuid().ToString();
 var clock=Stopwatch.StartNew();
 using(var limit=CancellationTokenSource.CreateLinkedTokenSource(token)){
 limit.CancelAfter(2750);
 using(limit.Token.Register(()=>r.Abort())){
 try{using(var resp=(HttpWebResponse)await r.GetResponseAsync().ConfigureAwait(false))return (int)resp.StatusCode==204?Math.Max(1,clock.ElapsedMilliseconds):0;}
 catch{return limit.IsCancellationRequested?-1:0;}}}}
 static async Task group(Node[] ns,CancellationToken token,Action<Node,long> report){
 if(token.IsCancellationRequested||ns.Length==0)return;
 Process proc=null;bool ready=false;var listeners=new List<TcpListener>();
 try{
 foreach(var n in ns){var l=new TcpListener(IPAddress.Loopback,0);l.Start();listeners.Add(l);}
 int[] ports=listeners.Select(l=>((IPEndPoint)l.LocalEndpoint).Port).ToArray();
 var cfg=batch(ns,ports);foreach(var l in listeners)l.Stop();
 if(token.IsCancellationRequested)return;
 proc=run(cfg,false,ns[0].x);
 for(int j=0;j<35&&!token.IsCancellationRequested&&!proc.HasExited;j++){
 try{using(var c=new TcpClient("127.0.0.1",ports.Last()))ready=true;break;}catch{}await Task.Delay(35).ConfigureAwait(false);}
 if(ready&&!proc.HasExited){
 await Task.WhenAll(ports.Select(async (port,i)=>{long ms=await request(port,token).ConfigureAwait(false);report(ns[i],ms);})).ConfigureAwait(false);return;}
 }catch{}finally{foreach(var l in listeners)l.Stop();kill(proc);if(proc!=null)proc.Dispose();}
 if(token.IsCancellationRequested)return;
 if(ns.Length==1){report(ns[0],-1);return;}
 int half=ns.Length/2;await group(ns.Take(half).ToArray(),token,report);await group(ns.Skip(half).ToArray(),token,report);
 }
 static async Task sweep(string[] links,CancellationToken token,Action<Node,long> report){
 var nodes=new List<Node>();foreach(var s in links){if(token.IsCancellationRequested)return;try{nodes.Add(parse(s));}catch{}}
 await Task.WhenAll(nodes.GroupBy(n=>n.x).Select(async bucket=>{
 var arr=bucket.ToArray();for(int i=0;i<arr.Length&&!token.IsCancellationRequested;i+=96)
 await group(arr.Skip(i).Take(96).ToArray(),token,report).ConfigureAwait(false);
 })).ConfigureAwait(false);}
 static async void check(){
 if(busy||vpn!=null)return;if(data.links.Count==0){page(2);return;}
 busy=true;page(4);var l=list("Servers");var before=l.SelectedItem as ListBoxItem;string keep=before==null?null:((Node)before.Tag).link;l.Items.Clear();refresh();
 var links=data.links.ToArray();var ok=new List<Node>();int done=0;var timer=Stopwatch.StartNew();
 var src=scan=new CancellationTokenSource();src.CancelAfter(9400);
 info("Быстрая проверка HTTPS   ·   до 10 секунд");
 try{
 var job=Task.Run(()=>sweep(links,src.Token,(n,ms)=>{
 if(ms<0||src.IsCancellationRequested)return;
 w.Dispatcher.BeginInvoke(new Action(()=>{if(scan!=src)return;done++;if(ms>0){n.ms=ms;ok.Add(n);row(n);get<StackPanel>("Empty").Visibility=Visibility.Collapsed;label("Count","Рабочие серверы   ·   "+ok.Count);}
 info("Проверено "+done+" из "+links.Length+"   ·   "+timer.Elapsed.TotalSeconds.ToString("F1")+" с");}));}));
 await Task.WhenAny(job,Task.Delay(9800));if(job.IsCompleted)await job;
 }catch{}finally{scan=null;src.CancelAfter(0);}
 if(closing)return;
 busy=false;checkedAt=DateTime.Now;l.Items.Clear();int selected=0;
 foreach(var n in ok.OrderBy(a=>a.ms)){if(n.link==keep)selected=l.Items.Count;row(n);}
 if(l.Items.Count>0)l.SelectedIndex=selected;refresh();
 info(timer.Elapsed.TotalSeconds.ToString("F1")+" с   ·   Работают "+ok.Count+" из "+links.Length+"   ·   Без подтверждения: "+(links.Length-done)+"   ·   Ошибки ответа: "+(done-ok.Count));}
 static Process bridge;
 static string val(Map m,string k,string d=""){object v;return m!=null&&m.TryGetValue(k,out v)&&v!=null?v.ToString():d;}
 static Map sub(Map m,string k){object o;return m!=null&&m.TryGetValue(k,out o)?o as Map:null;}
 static IEnumerable<Map> items(Map m,string k){object o;if(m!=null&&m.TryGetValue(k,out o)){if(o is Map)yield return (Map)o;else if(o is object[])foreach(var a in ((object[])o).OfType<Map>())yield return a;}}
 static void extract(Map root,List<string> links,string title){
 if(root==null)return;
 string name=val(root,"remarks",val(root,"name",title));
 foreach(var k in new[]{"configs","profiles","data","outbounds","servers"})foreach(var v in items(root,k))extract(v,links,name);
 if(val(root,"protocol",val(root,"type"))!="vless")return;
 var st=sub(root,"streamSettings")??root;var set=sub(root,"settings")??root;
 var addr=items(set,"vnext").FirstOrDefault()??set;var user=items(addr,"users").FirstOrDefault()??addr;
 var tls=sub(st,"tls");var real=sub(st,"realitySettings")??sub(tls,"reality");
 string security=val(st,"security",real!=null?"reality":tls!=null?"tls":"none");
 var t=real??sub(st,"tlsSettings")??tls;
 var tr=sub(st,"transport");string net=val(st,"network",val(tr,"type","tcp"));
 if(net=="splithttp")net="xhttp";
 var trans=sub(st,net+"Settings")??sub(st,"splithttpSettings")??tr;
 var q=HttpUtility.ParseQueryString("");
 q["type"]=net;q["security"]=security;q["flow"]=val(user,"flow");q["encryption"]=val(user,"encryption","none");
 q["sni"]=val(t,"serverName",val(t,"server_name"));q["fp"]=val(t,"fingerprint",val(sub(tls,"utls"),"fingerprint","chrome"));
 q["pbk"]=val(t,"publicKey",val(t,"password",val(t,"public_key")));q["sid"]=val(t,"shortId",val(t,"short_id"));
 q["path"]=val(trans,"path","/");q["mode"]=val(trans,"mode","auto");q["host"]=val(trans,"host",val(sub(trans,"headers"),"Host"));
 q["serviceName"]=val(trans,"serviceName",val(trans,"service_name"));
 string host=val(addr,"address",val(addr,"server"));if(host.Contains(":")&&!host.StartsWith("["))host="["+host+"]";
 var labelName=string.IsNullOrEmpty(name)?val(root,"tag",host):name;
 links.Add("vless://"+val(user,"id",val(user,"uuid"))+"@"+host+":"+val(addr,"port",val(addr,"server_port"))+"?"+q.ToString()+"#"+Uri.EscapeDataString(labelName+" · "+net.ToUpperInvariant()));
 }
 static List<string> decode(string body){
 if(string.IsNullOrWhiteSpace(body))throw new FormatException("empty");
 if(body.TrimStart().StartsWith("<"))throw new FormatException("html");
 var s=body.Trim().TrimStart('\uFEFF').Trim();var a=new List<string>();
 if(!s.StartsWith("[")&&!s.StartsWith("{")&&!s.Contains("vless://")){
 s=Regex.Replace(s,@"\s","").Replace('-','+').Replace('_','/');
 s=Encoding.UTF8.GetString(Convert.FromBase64String(s.PadRight((s.Length+3)/4*4,'='))).Trim().TrimStart('\uFEFF').Trim();}
 if(s.StartsWith("[")||s.StartsWith("{")){
 var obj=new JavaScriptSerializer().DeserializeObject(s);
 foreach(var m in (obj as object[]??new object[]{obj}).OfType<Map>())extract(m,a,"");
 }else a.AddRange(s.Split('\n'));
 var result=new List<string>();foreach(var line in a)try{result.Add(parse(line.Trim()).link);}catch{}
 if(result.Count==0){
 string msg=Uri.UnescapeDataString(s.Replace("+"," ")).ToLowerInvariant();
 if(Regex.IsMatch(msg,"лимит|limit.reached|too.many.devices"))throw new FormatException("limit");
 if(msg.Contains("hwid")||msg.Contains("идентификатор устройства"))throw new FormatException("hwid");
 if(msg.Contains("истек")||msg.Contains("expired"))throw new FormatException("expired");
 if(msg.Contains("vless://"))throw new FormatException("unsupported");
 }
 return result.Distinct().ToList();}
 static string download(string input,string device){
 var uri=new Uri(input);
 for(int i=0;i<5;i++){
 var r=(HttpWebRequest)WebRequest.Create(uri);r.Timeout=15000;r.ReadWriteTimeout=15000;r.UserAgent="Airway/1.2";
 if(device!=null){r.Headers["X-HWID"]=device;r.Headers["X-Device-OS"]="Windows";r.Headers["X-Device-Model"]="PC";r.Headers["X-Ver-OS"]=Environment.OSVersion.Version.ToString();}r.AllowAutoRedirect=false;
 r.AutomaticDecompression=DecompressionMethods.GZip|DecompressionMethods.Deflate;
 using(var response=(HttpWebResponse)r.GetResponse()){
 if(response.Headers["x-hwid-limit-reached"]=="true")throw new FormatException("limit");
 if(response.Headers["x-hwid-required"]=="true"&&device==null)throw new FormatException("hwid");
 if((int)response.StatusCode>=300){var to=new Uri(uri,response.Headers["Location"]);if(to.Scheme!="https"||to.Authority!=uri.Authority)throw new FormatException("redirect");uri=to;continue;}
 using(var sr=new StreamReader(response.GetResponseStream())){char[] b=new char[2097152];int count=sr.ReadBlock(b,0,b.Length);if(count==b.Length)throw new FormatException("size");return new string(b,0,count);}}}
 throw new FormatException("redirect");}
 static async void import(){
 string input=box("Input").Text.Trim();busy=true;refresh();info("Читаю профили…");
 try{
 bool remote=input.StartsWith("https://",StringComparison.OrdinalIgnoreCase);string device=null;
 if(remote&&get<CheckBox>("Device").IsChecked==true){
 var uri=new Uri(input);string host=uri.Authority;
 if(MessageBox.Show(w,"Передать на "+host+" постоянный случайный ID установки Airway и версию Windows? Провайдер может занять один слот устройства. Серийные номера и имя компьютера не передаются.","Регистрация устройства",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes){busy=false;refresh();info("Регистрация отменена. Запрос не отправлен.");return;}
 if(!data.installationIds.TryGetValue(host,out device)){device=Guid.NewGuid().ToString("N");data.installationIds[host]=device;save();}
 }
 var added=await Task.Run(()=>decode(remote?download(input,device):input));
 if(added.Count==0)throw new FormatException();data.links=data.links.Concat(added).Distinct().ToList();box("Input").Clear();save();busy=false;check();
 }catch(WebException e){busy=false;refresh();var r=e.Response as HttpWebResponse;info("Не удалось загрузить подписку. "+(r==null?e.Status.ToString():"HTTP "+(int)r.StatusCode)+". Можно вставить JSON вручную.");if(r!=null)r.Close();}
 catch(Exception e){busy=false;refresh();
 switch(e.Message){
 case "hwid":info(get<CheckBox>("Device").IsChecked==true?"Провайдер не принял ID Airway. Проверь доступные устройства в кабинете подписки.":"Провайдер сообщает о HWID. Отметь «Передать ID установки» и повтори импорт, если готов добавить устройство.");return;
 case "limit":info("Лимит устройств исчерпан. Проверь привязки в кабинете провайдера.");return;
 case "expired":info("Срок подписки истёк. Проверь статус у провайдера.");return;
 case "empty":info("Провайдер вернул пустой ответ.");return;
 case "html":info("Получена веб-страница. Вставь адрес подписки для VPN-клиентов или экспорт JSON.");return;
 case "unsupported":info("VLESS-ссылки получены, но среди них нет поддерживаемых Reality/TLS. Проверь экспорт JSON.");return;
 }
 info(e.Message=="redirect"?"Подписка перенаправляет на другой адрес. Вставь конечный HTTPS-адрес.":e.Message=="size"?"Подписка больше 2 МБ.":"Не найдены VLESS Reality/TLS. Вставь JSON с outbounds, ссылку vless:// или адрес подписки вместо страницы сайта.");}}
 static string xconfig(Node n){
 var u=new Uri(n.link);var q=HttpUtility.ParseQueryString(u.Query);var sec=q["security"];string host=u.IdnHost.Trim('[',']');
 var st=new Map{{"network","xhttp"},{"security",sec},{"xhttpSettings",new{path=q["path"]??"/",host=q["host"]??"",mode=q["mode"]??"auto"}}};
 string sni=string.IsNullOrEmpty(q["sni"])?host:q["sni"];
 if(sec=="reality")st["realitySettings"]=new{serverName=sni,password=q["pbk"],shortId=q["sid"]??"",fingerprint=string.IsNullOrEmpty(q["fp"])?"chrome":q["fp"]};
 else st["tlsSettings"]=new{serverName=sni};
 var ob=new{protocol="vless",settings=new{address=n.endpoint??host,port=u.Port,id=u.UserInfo,encryption="none",flow=q["flow"]??""},streamSettings=st};
 return json(new{log=new{loglevel="error"},inbounds=new[]{new{listen="127.0.0.1",port=n.o["server_port"],protocol="socks",settings=new{auth="password",accounts=new[]{new{user="air",pass=n.o["password"]}},udp=true}}},outbounds=new[]{ob}});}
 static async void toggle(){if(recovering){stop();info("Повтор отменён. VPN отключён.");return;}
 if(vpn!=null){stop();info("VPN остановлен.");return;}
 var item=list("Servers").SelectedItem as ListBoxItem;if(item==null){if(list("Servers").Items.Count>0)page(4);else check();return;}
 if(!data.privacy&&!proxy&&data.mode==1&&data.apps.Count==0){page(1);routesTab(false);info("Сначала выбери приложения.");return;}

 if(proxy&&MessageBox.Show(w,"Включить системный прокси Windows до отключения Airway? При аварийном завершении его может потребоваться отключить вручную.","Airway",MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
 var n=(Node)item.Tag;busy=true;refresh();info("Повторная проверка перед подключением…");
 if(data.privacy){try{n=await prepare(n);}catch{n=null;}if(closing)return;if(n==null){busy=false;refresh();info("Не удалось определить адрес сервера. VPN не запущен.");return;}}var result=await Task.Run(()=>probe(n));busy=false;if(closing)return;
 if(result==0){list("Servers").Items.Remove(item);refresh();info("Сервер перестал отвечать. Выбери другой.");return;}
 try{if(data.privacy){failures=0;startPrivacy(n);page(0);refresh();return;}if(n.x)bridge=run(xconfig(n),false,true);
 int port=0;if(proxy){var l=new TcpListener(IPAddress.Loopback,0);l.Start();port=((IPEndPoint)l.LocalEndpoint).Port;l.Stop();}
 vpn=run(config(n,port,proxy));
 if(proxy){bool ready=false;for(int i=0;i<40&&!vpn.HasExited;i++){try{using(var t=new TcpClient("127.0.0.1",port))ready=true;break;}catch{Thread.Sleep(40);}}if(!ready||vpn.HasExited)throw new Exception();setProxy(port);}
 since=DateTime.UtcNow;ticker.Start();page(0);info(proxy?"Прокси Windows включён. Отключай его через Airway.":"TUN запущен. Локальная сеть идёт напрямую. DNS может идти вне VPN.");}catch{stop();info("Ошибка запуска. Проверь другие VPN и системный прокси.");}refresh();}
static void profiles(){var l=list("Profiles");l.Items.Clear();label("Location",data.dir);if(Directory.Exists(data.dir))foreach(var f in Directory.GetFiles(data.dir,"general*.bat").OrderBy(f=>f.Length))l.Items.Add(Path.GetFileName(f));if(l.Items.Count>0)l.SelectedIndex=data.profile!=null&&l.Items.Contains(data.profile)?l.Items.IndexOf(data.profile):0;}
 static void add(string x){x=x.Trim().ToLowerInvariant();if(!Regex.IsMatch(x,@"^[\w .()+-]+\.exe$")){info("Укажи имя файла с расширением .exe");return;}if(!data.apps.Contains(x)){data.apps.Add(x);list("Apps").Items.Add(x);save();}box("Exe").Clear();}
  static bool proxy;static DateTime since;static long sent,received;static DateTime sample;
 static System.Net.NetworkInformation.NetworkInterface adapter;
 static readonly System.Windows.Threading.DispatcherTimer ticker=new System.Windows.Threading.DispatcherTimer{Interval=TimeSpan.FromSeconds(2)};
 static string rate(long b,double t){double v=b/Math.Max(.1,t);return v<1024?(int)v+" Б/с":v<1048576?(v/1024).ToString("F1")+" КБ/с":(v/1048576).ToString("F1")+" МБ/с";}
 static void tick(){
 if(vpn==null)return;
 if(vpn.HasExited||(bridge!=null&&bridge.HasExited)){if(data.privacy){recover();return;}stop();info("Процесс VPN завершился. Проверь конфигурацию и другие VPN.");return;}
 if(data.privacy)monitor();if(w.WindowState==WindowState.Minimized)return;
 DateTime now=DateTime.UtcNow;label("Time",(now-since).ToString(@"hh\:mm\:ss"));
 if(proxy)return;
 try{if(adapter==null)adapter=System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces().FirstOrDefault(i=>i.Name=="Airway");
 if(adapter==null)return;var stats=adapter.GetIPStatistics();double t=(now-sample).TotalSeconds;
 if(sample!=DateTime.MinValue){label("Up","↑  "+rate(Math.Max(0,stats.BytesSent-sent),t));label("Down","↓  "+rate(Math.Max(0,stats.BytesReceived-received),t));}
 sent=stats.BytesSent;received=stats.BytesReceived;sample=now;
 }catch{adapter=null;}}
 const string reg=@"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
 static string ours,old;static object enabled;
 [System.Runtime.InteropServices.DllImport("wininet.dll")]static extern bool InternetSetOption(IntPtr h,int option,IntPtr data,int len);
 static void notify(){InternetSetOption(IntPtr.Zero,39,IntPtr.Zero,0);InternetSetOption(IntPtr.Zero,37,IntPtr.Zero,0);}
 static void setProxy(int port){
 using(var k=Microsoft.Win32.Registry.CurrentUser.OpenSubKey(reg,true)){
 enabled=k.GetValue("ProxyEnable");old=k.GetValue("ProxyServer") as string;
 if(Convert.ToInt32(enabled)!=0||!string.IsNullOrEmpty(k.GetValue("AutoConfigURL") as string))throw new InvalidOperationException();
 ours="127.0.0.1:"+port;k.SetValue("ProxyServer",ours);k.SetValue("ProxyEnable",1);notify();}}
 static void restore(){
 if(ours==null)return;
 using(var k=Microsoft.Win32.Registry.CurrentUser.OpenSubKey(reg,true)){
 if((string)k.GetValue("ProxyServer")==ours){
 if(enabled==null)k.DeleteValue("ProxyEnable",false);else k.SetValue("ProxyEnable",enabled);
 if(old==null)k.DeleteValue("ProxyServer",false);else k.SetValue("ProxyServer",old);notify();}ours=null;}}
 static void stop(){epoch++;if(recovering)busy=false;recovering=verified=checking=false;targetNode=null;
 try{restore();}catch{MessageBox.Show("Проверь системный прокси Windows. Восстановление не удалось.");}
 ticker.Stop();kill(vpn);kill(bridge);vpn=bridge=null;adapter=null;sample=DateTime.MinValue;
 label("Time","00:00:00");label("Up","↑  0 Б/с");label("Down","↓  0 Б/с");refresh();}
 static void setup(){privacyInit();initSplit();
 using(var stream=typeof(Airway).Assembly.GetManifestResourceStream("eye.png")){var b=new System.Windows.Media.Imaging.BitmapImage();b.BeginInit();b.CacheOption=System.Windows.Media.Imaging.BitmapCacheOption.OnLoad;b.DecodePixelWidth=1050;b.StreamSource=stream;b.EndInit();b.Freeze();get<Image>("Eye").Source=b;}
 on("Exit",()=>w.Close());on("HomeAdd",()=>page(2));on("Paste",()=>{page(2);box("Input").Text=Clipboard.GetText();info("Проверь данные и нажми «Добавить и проверить».");});
 on("Choose",()=>page(4));on("Back",()=>page(0));on("HomeTest",check);
 on("Tun",()=>{privacyMode(false);proxy=false;refresh();info("TUN использует правила для приложений.");});
 on("Proxy",()=>{privacyMode(false);proxy=true;refresh();info("Только приложения, использующие прокси Windows. Правила TUN и счётчики скорости недоступны.");});
 ticker.Tick+=(sender,e)=>{tick();if(w.IsVisible && w.WindowState!=WindowState.Minimized)serviceStatus();};
 }
 static void snapshot(){
 w.Width=1000;w.Height=710;w.ShowInTaskbar=false;w.WindowStartupLocation=WindowStartupLocation.Manual;w.Left=-9000;w.Top=-9000;w.Show();w.UpdateLayout();
 for(int i=4;i>=0;i--){page(i);w.UpdateLayout();var root=(FrameworkElement)w.Content;
 var bmp=new System.Windows.Media.Imaging.RenderTargetBitmap((int)root.ActualWidth,(int)root.ActualHeight,96,96,PixelFormats.Pbgra32);bmp.Render(root);
 var enc=new System.Windows.Media.Imaging.PngBitmapEncoder();enc.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(bmp));using(var fs=File.Create("../work/noct"+i+".png"))enc.Save(fs);}
 w.Close();}
static void init(){
 using(var stream=typeof(Airway).Assembly.GetManifestResourceStream("View.xaml"))w=(Window)XamlReader.Load(stream);
 setup();initSites();initMotion();for(int i=0;i<5;i++){int a=i;on("N"+i,()=>page(a));}
 foreach(var x in data.apps)list("Apps").Items.Add(x);
 for(int i=0;i<3;i++){int a=i;var r=get<RadioButton>(new[]{"All","Only","Except"}[i]);r.IsChecked=data.mode==i;r.Checked+=(s,e)=>{data.mode=a;save();info("Правило сохранено. Локальные адреса подключаются напрямую.");};}
 on("Plus",()=>add(box("Exe").Text));on("Browse",()=>{var d=new Microsoft.Win32.OpenFileDialog{Filter="Программы|*.exe",Multiselect=true};if(d.ShowDialog()==true)foreach(var x in d.FileNames)add(Path.GetFileName(x));});
 on("Minus",()=>{var l=list("Apps");if(l.SelectedIndex>=0){data.apps.RemoveAt(l.SelectedIndex);l.Items.RemoveAt(l.SelectedIndex);save();}});
 on("Clear",()=>{if(MessageBox.Show("Удалить все сохранённые профили?","Airway",MessageBoxButton.YesNo)==MessageBoxResult.Yes){data.links.Clear();list("Servers").Items.Clear();save();info("Список очищен.");}});
 on("Add",()=>page(2));on("Test",check);on("Import",import);on("Action",toggle);on("Power",toggle);
 list("Servers").SelectionChanged+=(s,e)=>refresh();

 on("VideoSwitch",()=>setService(false,!runningService(false)));on("ChatSwitch",()=>setService(true,!runningService(true))); profiles();page(0);refresh();info("Добавь VLESS-ссылку на вкладке «Подписка». Ключ остаётся на устройстве.");

 w.Closed+=(s,e)=>{closing=true;if(scan!=null)scan.Cancel();stop();};}
 [STAThread]public static int Main(string[] args){
 Directory.SetCurrentDirectory(AppDomain.CurrentDomain.BaseDirectory);
 ServicePointManager.SecurityProtocol=SecurityProtocolType.Tls12;
 try{
 if(args.Contains("--compact-media"))return minimizeMediaUI()?0:2;if(args.Contains("--servicecheck"))return serviceCheck();if(args.Contains("--routes"))return routeTest();if(args.Contains("--motion"))return motionTest();if(args.Contains("--idle")){var testApp=new Application();init();w.WindowStartupLocation=WindowStartupLocation.Manual;w.Left=-9000;w.Top=-9000;w.ShowInTaskbar=false;var end=new System.Windows.Threading.DispatcherTimer{Interval=TimeSpan.FromSeconds(12)};end.Tick+=(o,e)=>w.Close();end.Start();testApp.Run(w);return 0;}
 if(args.Contains("--recovery"))return recoveryTest();if(args.Contains("--preview")){data.privacy=true;data.reduceMotion=true;init();snapshot();return 0;}
 if(args.Contains("--bench")){
 var local=new TcpListener(IPAddress.Loopback,0);local.Start(512);int pt=((IPEndPoint)local.LocalEndpoint).Port;
 var links=Enumerable.Range(0,167).Select(i=>"vless://00000000-0000-4000-8000-000000000001@127.0.0.1:"+pt+"?security=tls&sni=example.org&type="+(i<10?"xhttp":"tcp")+"#"+i).ToArray();
 var checkBatch=batch(links.Take(10).Select(parse).ToArray(),Enumerable.Range(35001,10).ToArray());var xpTest=run(checkBatch,true,true);xpTest.WaitForExit();if(xpTest.ExitCode!=0)return 21;
 var src=new CancellationTokenSource(9400);int count=0,timeouts=0,connected=0;
 var sockets=new List<TcpClient>();var accept=Task.Run(async()=>{try{while(true){sockets.Add(await local.AcceptTcpClientAsync());Interlocked.Increment(ref connected);}}catch{}});
 var sw=Stopwatch.StartNew();
 sweep(links,src.Token,(n,ms)=>{Interlocked.Increment(ref count);if(ms<0)Interlocked.Increment(ref timeouts);}).Wait();
 local.Stop();accept.Wait();foreach(var c in sockets)c.Close();File.WriteAllText("bench.txt",sw.ElapsedMilliseconds+" ms completed "+count+" timeout "+timeouts+" connected "+connected);
 return connected>=160&&sw.ElapsedMilliseconds<10500?0:14;}
 if(args.Contains("--test")){
 foreach(var message in new[]{"HWID required","device limit reached","expired"}){
 var rawNotice="vless://00000000-0000-4000-8000-000000000001@127.0.0.1:1#"+Uri.EscapeDataString(message);
 try{decode(Convert.ToBase64String(Encoding.UTF8.GetBytes(rawNotice)));return 22;}catch(FormatException ex){if(ex.Message!=message.Split(' ')[message.StartsWith("device")?1:0].ToLowerInvariant())return 23;}}

 init();if(get<CheckBox>("Device").IsChecked!=false)return 26;w.Measure(new Size(1010,740));w.Arrange(new Rect(0,0,1010,740));data.apps.Add("chrome.exe");
 foreach(string type in new[]{"tcp","ws","grpc","xhttp"}){
 var n=parse("vless://00000000-0000-4000-8000-000000000001@example.org:443?security=reality&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&sid=ab&sni=example.org&type="+type+"#Test");
 var privacyTest=run(secureConfig(n),true);privacyTest.WaitForExit();if(privacyTest.ExitCode!=0)return 88;if(n.x){var xp=run(xconfig(n),true,true);xp.WaitForExit();if(xp.ExitCode!=0)return 8;}
 for(int i=0;i<4;i++){data.mode=i%3;var p=run(config(n,i==3?12345:0),true);p.WaitForExit();if(p.ExitCode!=0)return 5;}}
 var profile=new{remarks="Тест",outbounds=new[]{new{protocol="vless",settings=new{vnext=new[]{new{address="example.org",port=443,users=new[]{new{id="00000000-0000-4000-8000-000000000001"}}}}},streamSettings=new{network="xhttp",security="reality",realitySettings=new{serverName="example.org",publicKey="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",shortId="ab"},xhttpSettings=new{path="/abc?a=1&b=2"}}}}};
 var raw=json(new[]{profile});var paths=decode(Convert.ToBase64String(Encoding.UTF8.GetBytes(raw)));if(paths.Count!=1||!parse(paths[0]).x||!xconfig(parse(paths[0])).Contains("/abc?a=1"))return 12;
 var flat=json(new{protocol="vless",settings=new{address="example.org",port=443,id="00000000-0000-4000-8000-000000000001"},streamSettings=new{network="grpc",security="tls"}});
 if(decode(flat).Count!=1||decode(json(profile)).Count!=1)return 13;
 var bad=parse("vless://00000000-0000-4000-8000-000000000001@127.0.0.1:1?security=tls&type=tcp#offline");
 if(probe(bad)!=0)return 9;
 return 0;}
 if(File.Exists(file))data=new JavaScriptSerializer().Deserialize<Data>(Encoding.UTF8.GetString(ProtectedData.Unprotect(File.ReadAllBytes(file),null,DataProtectionScope.CurrentUser)));
 data.dir=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Media");var app=new Application();init();if(data.links.Count>0)info("Нажми «Проверить серверы», чтобы обновить список.");w.ContentRendered+=(s,e)=>startServices();app.Run(w);return 0;
 }catch(Exception e){if(args.Length>0)File.WriteAllText("test-error.txt",e.ToString());else MessageBox.Show("Ошибка запуска Airway: "+e.GetType().Name);return 1;}}
}


















