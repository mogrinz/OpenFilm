// OpenFilm 8-bit Custom color filter. No system calls.
// Compile with strict float evaluation and without fused multiply-add.
#ifdef _WIN32
#define API __declspec(dllexport)
int _fltused=0;
#else
#define API __attribute__((visibility("default")))
#endif
static inline int clamp(int x,int n){return x<0?0:x>=n?n-1:x;}
static inline float pos(float x){return x<0?0:x;}
static inline float sat(float x){return x>1?1:pos(x);}
static inline float kernel(float a,float b,float c,float d,float e){
 return (a+e+4.f*(b+d)+6.f*c)*.0625f;
}
static void blur(const float* src,float* dst,float* restrict t,int w,int h,int small){
 for(int y=0;y<h;y++){
  const float* p=src+y*w;
  float* q=t+y*w;
  for(int x=0;x<w;x++){
   int l=x?x-1:0,r=x<w-1?x+1:w-1;
   q[x]=small?(p[l]+2.f*p[x]+p[r])*.25f:kernel(p[clamp(x-2,w)],p[l],p[x],p[r],p[clamp(x+2,w)]);
  }
 }
 for(int y=0;y<h;y++){
  float *a=t+w*clamp(y-2,h), *b=t+w*clamp(y-1,h), *c=t+w*y;
  float *d=t+w*clamp(y+1,h), *e=t+w*clamp(y+2,h);
  for(int x=0;x<w;x++)dst[y*w+x]=small?(b[x]+2.f*c[x]+d[x])*.25f:kernel(a[x],b[x],c[x],d[x],e[x]);
 }
}
#define LOOP for(int i=0;i<n;i++)
#define BLUR(a,b) blur(a,b,tmp,w,h,0)
API int process(int w,int h,const float *red,const float *green,const float *blue,
 float *s,int capacity,float *out){
 if(w<1||h<1||w>2048||h>256||capacity<20*w*h)return -1;
 int n=w*h;
 float *tmp=s,*l=s+n,*avg=s+2*n,*sq=s+3*n,*edge=s+4*n,*dark=s+5*n;
 float *light=s+6*n,*guard=s+7*n,*delta=s+8*n,*mean=s+9*n,*var=s+10*n;
 float *dr=s+11*n,*er=s+12*n,*cr=s+13*n,*db=s+14*n,*eb=s+15*n,*cb=s+16*n;
 LOOP{l[i]=.2126f*red[i]+.7152f*green[i]+.0722f*blue[i];sq[i]=l[i]*l[i];}
 BLUR(l,avg); BLUR(sq,sq); blur(l,light,tmp,w,h,1);
 LOOP{
  edge[i]=1.f/(1.f+pos(sq[i]-avg[i]*avg[i])/.003025f);
  float d=sat((.55f-avg[i])/.4f);
  dark[i]=d*d*(3.f-2.f*d);
  light[i]=(light[i]-l[i])*edge[i]*(.35f+.65f*dark[i]*62.f/100.f);
 }
 BLUR(sq,sq);BLUR(sq,sq);BLUR(avg,avg);BLUR(avg,avg);
 LOOP guard[i]=1.f/(1.f+pos(sq[i]-avg[i]*avg[i])/.002025f);
 for(int j=0;j<2;j++){
  const float *channel=j?blue:red;
  float *sm=j?db:dr,*ex=j?eb:er,*broad=j?cb:cr;
  LOOP{delta[i]=channel[i]-l[i];var[i]=delta[i]*delta[i];}
  BLUR(delta,mean);BLUR(var,var);BLUR(mean,broad);BLUR(broad,broad);
  LOOP{
   sm[i]=(mean[i]-delta[i])*edge[i]/(1.f+pos(var[i]-mean[i]*mean[i])/.0049f);
   ex[i]=(broad[i]-delta[i]-.85f*sm[i])*guard[i];
  }
 }
 LOOP{
  float ar=__builtin_fabsf(cr[i]), ab=__builtin_fabsf(cb[i]);
  float coherent=sat(((ar>ab?ar:ab)-.012f)/.065f);
  avg[i]=42.f*(1.f-coherent*90.f/100.f)/100.f;
  delta[i]=-(.2126f*dr[i]+.0722f*db[i])/.7152f;
  mean[i]=-(.2126f*er[i]+.0722f*eb[i])/.7152f;
 }
 for(int j=0;j<3;j++){
  const float *chan=j==0?red:j==1?green:blue;
  float *dc=j==0?dr:j==1?delta:db,*ex=j==0?er:j==1?mean:eb;
  LOOP{
   float v=chan[i]+light[i]+dc[i]*.85f;
   v=v+ex[i]*dark[i]*.68f;
   v=v+(l[i]+light[i]-v)*dark[i]*avg[i];
   out[j*n+i]=sat(v*(1.f-dark[i]*.18f))*255.f;
  }
 }
 return 0;
}
