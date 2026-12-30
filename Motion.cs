using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;
using System.IO;
partial class Airway{
 static int visiblePage=-1;
 static bool running,connected;
 static bool animate{get{return w.IsLoaded&&!closing&&w.WindowState!=WindowState.Minimized&&get<CheckBox>("Motion").IsChecked==true;}}
 static DoubleAnimation tween(double from,double to,int ms){
 var a=new DoubleAnimation(from,to,TimeSpan.FromMilliseconds(ms)){EasingFunction=new CubicEase{EasingMode=EasingMode.EaseOut},FillBehavior=FillBehavior.Stop};
 Timeline.SetDesiredFrameRate(a,45);return a;}
 static void appear(FrameworkElement el,double shift,int duration){
 if(!animate)return;
 var t=new TranslateTransform();el.RenderTransform=t;
 t.BeginAnimation(TranslateTransform.YProperty,tween(shift,0,duration));
 el.BeginAnimation(UIElement.OpacityProperty,tween(.12,1,duration));}
 static void scale(FrameworkElement el,double to,int duration){
 var s=el.RenderTransform as ScaleTransform;
 if(s==null||s.IsFrozen){s=new ScaleTransform();el.RenderTransformOrigin=new Point(.5,.5);el.RenderTransform=s;}
 double from=s.ScaleX;s.ScaleX=s.ScaleY=to;
 s.BeginAnimation(ScaleTransform.ScaleXProperty,animate?tween(from,to,duration):null);
 s.BeginAnimation(ScaleTransform.ScaleYProperty,animate?tween(from,to,duration):null);}
 static void hover(Button b){
 if(!animate){scale(b,1,1);return;}
 bool power=b.Name=="Power";
 double k=!b.IsEnabled?1:b.IsPressed?(power?.91:.965):b.IsMouseOver?(power?1.07:1.017):1;
 scale(b,k,b.IsPressed?90:180);
 if(power)scale(get<Image>("Eye"),b.IsMouseOver&&b.IsEnabled?1.04:1,380);}
 static void bindButtons(DependencyObject parent){
 foreach(object obj in LogicalTreeHelper.GetChildren(parent)){
 var el=obj as FrameworkElement;if(el==null)continue;var b=el as Button;
 if(b!=null){
 b.MouseEnter+=(s,e)=>hover(b);b.MouseLeave+=(s,e)=>hover(b);
 b.IsEnabledChanged+=(s,e)=>hover(b);
 b.PreviewMouseLeftButtonDown+=(s,e)=>scale(b,animate?(b.Name=="Power"?.91:.965):1,90);
 b.LostMouseCapture+=(s,e)=>hover(b);
 b.PreviewMouseLeftButtonUp+=(s,e)=>b.Dispatcher.BeginInvoke(new Action(()=>hover(b)));
 }else bindButtons(el);
 }}
 static void wave(){
 if(!animate||visiblePage!=0)return;
 var h=get<FrameworkElement>("Wave");var tr=new ScaleTransform();h.RenderTransform=tr;
 tr.BeginAnimation(ScaleTransform.ScaleXProperty,tween(.95,1.66,650));tr.BeginAnimation(ScaleTransform.ScaleYProperty,tween(.95,1.66,650));
 h.BeginAnimation(UIElement.OpacityProperty,tween(.86,0,650));}
 static void motionPage(int n){
 if(visiblePage!=n){visiblePage=n;appear(get<FrameworkElement>("P"+n),10,235);if(n==0)wave();else appear(get<TextBlock>("TitleText"),5,200);}
 motionBusy();}
 static void motionBusy(){
 var ring=get<FrameworkElement>("Orbit");var track=get<FrameworkElement>("Track");
 bool on=busy&&animate;
 ring.Visibility=busy&&visiblePage==0?Visibility.Visible:Visibility.Collapsed;
 track.Visibility=busy&&visiblePage==4?Visibility.Visible:Visibility.Collapsed;
 if(running==on)return;running=on;
 var rt=ring.RenderTransform as RotateTransform;if(rt==null||rt.IsFrozen)ring.RenderTransform=rt=new RotateTransform();var bar=get<FrameworkElement>("Bar");var st=bar.RenderTransform as ScaleTransform;if(st==null||st.IsFrozen)bar.RenderTransform=st=new ScaleTransform();
 rt.BeginAnimation(RotateTransform.AngleProperty,null);st.BeginAnimation(ScaleTransform.ScaleXProperty,null);
 if(!on)return;
 var turn=new DoubleAnimation(0,360,TimeSpan.FromMilliseconds(1150)){RepeatBehavior=RepeatBehavior.Forever};
 Timeline.SetDesiredFrameRate(turn,30);rt.BeginAnimation(RotateTransform.AngleProperty,turn);
 var progress=new DoubleAnimation(.06,1,TimeSpan.FromMilliseconds(9600)){FillBehavior=FillBehavior.HoldEnd};
 Timeline.SetDesiredFrameRate(progress,20);st.BeginAnimation(ScaleTransform.ScaleXProperty,progress);}
 static void motionRefresh(bool active){
 motionBusy();if(connected!=active){connected=active;wave();appear(get<TextBlock>("Status"),6,240);}}
 static void initMotion(){
 var toggle=get<CheckBox>("Motion");toggle.IsChecked=SystemParameters.ClientAreaAnimation&&!data.reduceMotion;
 toggle.Click+=(s,e)=>{data.reduceMotion=toggle.IsChecked!=true;scale(get<Image>("Eye"),1,200);motionBusy();save();};
 bindButtons(w);
 w.Loaded+=(s,e)=>{appear(get<FrameworkElement>("P0"),12,340);wave();};
 w.StateChanged+=(s,e)=>motionBusy();
 }
 static int motionTest(){
 var app=new Application();init();w.WindowStartupLocation=WindowStartupLocation.Manual;w.Left=-9000;w.Top=-9000;w.ShowInTaskbar=false;
 int i=0;var timer=new DispatcherTimer{Interval=TimeSpan.FromMilliseconds(125)};
 timer.Tick+=(s,e)=>{i++;
 if(i==1){get<CheckBox>("Motion").IsChecked=true;busy=true;refresh();}
 if(i==3){if(!running||!((RotateTransform)get<FrameworkElement>("Orbit").RenderTransform).HasAnimatedProperties)Environment.Exit(31);page(4);}
 if(i==4&& !get<FrameworkElement>("P4").HasAnimatedProperties)Environment.Exit(32);
 if(i==6){busy=false;refresh();page(1);}
 if(i==7){page(0);wave();}
 if(i==14){if(running||((RotateTransform)get<FrameworkElement>("Orbit").RenderTransform).HasAnimatedProperties)Environment.Exit(33);timer.Stop();w.Close();}
 };timer.Start();app.Run(w);return 0;}
}

