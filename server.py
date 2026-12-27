import hashlib,hmac,json,os,re,secrets,time,psycopg
from psycopg.rows import dict_row
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from urllib.parse import urlparse,parse_qs
TYPES={'image/jpeg':'jpg','image/png':'png','image/webp':'webp','video/mp4':'mp4','video/webm':'webm','video/3gpp':'3gp','audio/webm':'weba','audio/mp4':'m4a'}
SIG={};FAILS={};UPS={};DIR=os.path.dirname(os.path.abspath(__file__))
class Conn(psycopg.Connection):
    def q(self,sql,a=()):
        if re.search(r'\?\d',sql): return self.execute(re.sub(r'\?(\d)',r'%(p\1)s',sql),{'p%d'%(i+1):v for i,v in enumerate(a)})
        return self.execute(sql.replace('?','%s'),a or None)
def db(): return Conn.connect(os.environ['DATABASE_URL'],row_factory=dict_row)
with db() as c:
    for t in ['users(id serial primary key,name text unique,salt bytea,hash bytea,avatar text,bio text)',
        'sessions(token text primary key,uid int)',
        'messages(id serial primary key,src int,dst int,text text,at bigint,kind text,file text)',
        'posts(id serial primary key,uid int,kind text,file text,caption text,at bigint)',
        'likes(post int,uid int,primary key(post,uid))',
        'comments(id serial primary key,post int,uid int,text text)',
        'files(name text primary key,data bytea)']: c.q('create table if not exists '+t)
def pw(p,s): return hashlib.pbkdf2_hmac('sha256',p.encode(),s,200000)
class Err(Exception): pass
class H(BaseHTTPRequestHandler):
    timeout=120
    def out(s,code,data):
        b=json.dumps(data).encode();s.send_response(code)
        for k,v in [('Content-Type','application/json'),('Content-Length',str(len(b))),('Access-Control-Allow-Origin','*'),('X-Content-Type-Options','nosniff')]: s.send_header(k,v)
        s.end_headers();s.wfile.write(b)
    def do_OPTIONS(s):
        s.send_response(204)
        for k,v in [('Origin','*'),('Headers','Authorization,Content-Type'),('Methods','GET,POST')]: s.send_header('Access-Control-Allow-'+k,v)
        s.end_headers()
    def do_GET(s): s.run()
    def do_POST(s): s.run()
    def media(s,name):
        with db() as c:
            r=c.q('select octet_length(data) n from files where name=?',(name,)).fetchone()
            if not r: return s.out(404,{'error':'нет файла'})
            size=r['n'];a,b=0,size-1
            m=re.match(r'bytes=(\d+)-(\d*)',s.headers.get('Range',''))
            if m: a=int(m[1]);b=min(int(m[2] or b),b)
            if a>b: return s.out(416,{})
            data=c.q('select substring(data from ? for ?) d from files where name=?',(a+1,b-a+1,name)).fetchone()['d']
        s.send_response(206 if m else 200)
        ext=name.rsplit('.',1)[-1]
        s.send_header('Content-Type',next((k for k,v in TYPES.items() if v==ext),'application/octet-stream'))
        s.send_header('Accept-Ranges','bytes');s.send_header('Content-Length',str(len(data)))
        if m: s.send_header('Content-Range',f'bytes {a}-{b}/{size}')
        s.end_headers();s.wfile.write(data)
    def run(s):
        u=urlparse(s.path);q={k:v[0] for k,v in parse_qs(u.query).items()}
        if u.path.startswith('/media/'): return s.media(u.path[7:])
        if u.path=='/version':
            f=os.path.join(DIR,'version.txt');return s.out(200,{'version':int(open(f).read()) if os.path.isfile(f) else 8})
        if u.path=='/app.apk':
            f=os.path.join(DIR,'app.apk')
            if not os.path.isfile(f): return s.out(404,{'error':'нет файла'})
            b=open(f,'rb').read();s.send_response(200);s.send_header('Content-Type','application/vnd.android.package-archive');s.send_header('Content-Length',str(len(b)));s.end_headers();return s.wfile.write(b)
        c=db()
        try:
            with c: r=s.api(c,u.path,q)
            s.out(200,r)
        except Err as e: s.out(400,{'error':str(e)})
        except psycopg.Error: s.out(400,{'error':'ошибка базы, повторите'})
        except (KeyError,ValueError,TypeError,AttributeError):
            s.out(400,{'error':'неверный запрос'})
        finally: c.close()

    def api(s,c,path,q):
        n=int(s.headers.get('Content-Length') or 0)
        if not 0<=n<=10*2**20:
            left=min(max(n,0),60*2**20)
            while left>0:
                x=s.rfile.read(min(left,65536))
                if not x: break
                left-=len(x)
            raise Err('Файл больше 10 МБ')
        token=s.headers.get('Authorization','')
        row=c.q('select uid from sessions where token=?',(token,)).fetchone()
        me=row['uid'] if row else None
        if path=='/upload':
            if not me: raise Err('Войдите заново')
            ctype=s.headers.get('Content-Type','').split(';')[0];ext=TYPES.get(ctype);kind=q['kind']
            if not ext or kind not in('story','post','avatar','image','video','voice','circle'): raise Err('Такой файл не поддерживается')
            if kind in('avatar','image') and not ctype.startswith('image'): raise Err('Нужно фото')
            recent=[t for t in UPS.get(me,[]) if time.time()-t<3600]
            if len(recent)>=40: raise Err('Слишком много файлов, попробуйте через час')
            UPS[me]=recent+[time.time()]
            name=secrets.token_hex(16)+'.'+ext
            data=s.rfile.read(n)
            if len(data)!=n: raise Err('Загрузка прервана')
            c.q('insert into files values(?,?)',(name,data))
            if kind=='avatar': c.q('update users set avatar=? where id=?',(name,me))
            elif kind in('story','post'): c.q('insert into posts(uid,kind,file,caption,at) values(?,?,?,?,?)',(me,kind,name,q.get('caption','')[:300],int(time.time())))
            else:
                label={'image':'📷 Фото','video':'🎬 Видео','voice':'🎤 Голосовое','circle':'⭕ Кружок'}[kind]
                c.q('insert into messages(src,dst,text,at,kind,file) values(?,?,?,?,?,?)',(me,int(q['peer']),label,int(time.time()),kind,name))
            return {}
        if n>60000: raise Err('Слишком длинный запрос')
        d=json.loads(s.rfile.read(n) or b'{}')
        if path in('/register','/login'):
            name=d['name'].strip().lower();p=d['password']
            if path=='/register':
                if not re.fullmatch(r'[a-zа-яё0-9_]{3,20}',name): raise Err('Имя: 3–20 букв, цифр или _')
                if len(p)<6: raise Err('Пароль: минимум 6 символов')
                salt=os.urandom(16)
                try: c.q('insert into users(name,salt,hash) values(?,?,?)',(name,salt,pw(p,salt)))
                except psycopg.IntegrityError: raise Err('Имя занято')
            count,since=FAILS.get(name,(0,0))
            if time.time()-since>300: count=0
            if count>=5: raise Err('Много неудачных попыток. Подождите 5 минут.')
            x=c.q('select * from users where name=?',(name,)).fetchone()
            if not x or not hmac.compare_digest(x['hash'],pw(p,x['salt'])):
                FAILS[name]=(count+1,time.time())
                raise Err('Неверное имя или пароль')
            FAILS.pop(name,None)
            t=secrets.token_hex(24);c.q('insert into sessions values(?,?)',(t,x['id']));return {'token':t,'id':x['id'],'name':name}
        if not me: raise Err('Войдите заново')
        rows=lambda sql,*a:[dict(r) for r in c.q(sql,a)]
        if path=='/logout': c.q('delete from sessions where token=?',(token,));return {}
        if path=='/me':
            if s.command=='POST': c.q('update users set bio=? where id=?',(d['bio'][:200],me))
            return rows('select name,avatar,bio from users where id=?',me)[0]
        if path=='/password':
            x=c.q('select * from users where id=?',(me,)).fetchone()
            if not hmac.compare_digest(x['hash'],pw(d['old'],x['salt'])): raise Err('Старый пароль неверный')
            if len(d['new'])<6: raise Err('Пароль: минимум 6 символов')
            salt=os.urandom(16);c.q('update users set salt=?,hash=? where id=?',(salt,pw(d['new'],salt),me))
            c.q('delete from sessions where uid=? and token!=?',(me,token));return {}
        if path=='/signal' and s.command=='POST':
            box=SIG.setdefault(int(d['peer']),[])
            if len(box)<20: box.append({'from':me,'name':c.q('select name from users where id=?',(me,)).fetchone()['name'],'data':d['data'],'at':time.time()})
            return {}
        if path=='/signal': return [x for x in SIG.pop(me,[]) if time.time()-x['at']<30]
        if path=='/users': return rows('''select * from (select id,name,avatar,bio,(select text from messages where (src=u.id and dst=?1) or (src=?1 and dst=u.id) order by id desc limit 1) as last
            from users u where id!=?1 and strpos(name,?2)>0 limit 1000) t order by t.last is null,name limit 100''',me,q.get('q','').lower())
        if path=='/messages' and s.command=='GET':
            return rows('select * from messages where id>?3 and ((src=?1 and dst=?2) or (src=?2 and dst=?1)) order by id',me,int(q['peer']),int(q.get('after',0)))
        if path=='/messages':
            t=d['text'].strip()[:4000]
            if t: c.q('insert into messages(src,dst,text,at) values(?,?,?,?)',(me,int(d['peer']),t,int(time.time())))
            return {}
        if path in('/feed','/stories'):
            w="p.kind='post'" if path=='/feed' else "p.kind='story' and p.at>%d"%(time.time()-86400)
            return rows(f'''select p.id,p.file,p.caption,u.name,u.avatar,(select count(*) from likes where post=p.id) likes,
            exists(select 1 from likes where post=p.id and uid=?) liked,(select count(*) from comments where post=p.id) comments
            from posts p join users u on u.id=p.uid where {w} order by p.id desc limit 50''',me)
        if path=='/like':
            a=(int(d['post']),me)
            if not c.q('delete from likes where post=? and uid=?',a).rowcount: c.q('insert into likes values(?,?)',a)
            return {}
        if path=='/comments': return rows('select u.name,m.text from comments m join users u on u.id=m.uid where post=? order by m.id',int(q['post']))
        if path=='/comment':
            t=d['text'].strip()[:500]
            if t: c.q('insert into comments(post,uid,text) values(?,?,?)',(int(d['post']),me,t))
            return {}
        raise Err('неизвестный адрес')
if __name__=='__main__':
    port=int(os.environ.get('PORT',8000));print('Сервер запущен, порт',port)
    ThreadingHTTPServer(('0.0.0.0',port),H).serve_forever()
