import hashlib,hmac,json,os,re,secrets,sqlite3,time
from http.server import ThreadingHTTPServer,BaseHTTPRequestHandler
from urllib.parse import urlparse,parse_qs
os.makedirs('media',exist_ok=True)
TYPES={'image/jpeg':'jpg','image/png':'png','image/webp':'webp','video/mp4':'mp4','video/webm':'webm','video/3gpp':'3gp'}
def db():
    c=sqlite3.connect('data.db',timeout=10);c.row_factory=sqlite3.Row;return c
with db() as c: c.executescript('''
create table if not exists users(id integer primary key,name text unique,salt blob,hash blob);
create table if not exists sessions(token text primary key,uid int);
create table if not exists messages(id integer primary key,src int,dst int,text text,at int);
create table if not exists posts(id integer primary key,uid int,kind text,file text,caption text,at int);
create table if not exists likes(post int,uid int,primary key(post,uid));
create table if not exists comments(id integer primary key,post int,uid int,text text);''')
def pw(p,s): return hashlib.pbkdf2_hmac('sha256',p.encode(),s,200000)
class Err(Exception): pass
class H(BaseHTTPRequestHandler):
    timeout=120
    def out(s,code,data):
        b=json.dumps(data).encode();s.send_response(code)
        for k,v in [('Content-Type','application/json'),('Content-Length',str(len(b))),('Access-Control-Allow-Origin','*')]: s.send_header(k,v)
        s.end_headers();s.wfile.write(b)
    def do_OPTIONS(s):
        s.send_response(204)
        for k,v in [('Origin','*'),('Headers','Authorization,Content-Type'),('Methods','GET,POST')]: s.send_header('Access-Control-Allow-'+k,v)
        s.end_headers()
    def do_GET(s): s.run()
    def do_POST(s): s.run()
    def media(s,name):
        p='media/'+name
        if not re.fullmatch(r'[\w-]+\.\w+',name) or not os.path.isfile(p): return s.out(404,{'error':'нет файла'})
        size=os.path.getsize(p);a,b=0,size-1
        m=re.match(r'bytes=(\d+)-(\d*)',s.headers.get('Range',''))
        if m: a=int(m[1]);b=min(int(m[2] or b),b)
        if a>b: return s.out(416,{})
        s.send_response(206 if m else 200)
        ext=name.rsplit('.',1)[1]
        s.send_header('Content-Type',next(k for k,v in TYPES.items() if v==ext))
        s.send_header('Accept-Ranges','bytes');s.send_header('Content-Length',str(b-a+1))
        if m: s.send_header('Content-Range',f'bytes {a}-{b}/{size}')
        s.end_headers()
        with open(p,'rb') as f:
            f.seek(a);left=b-a+1
            while left:
                x=f.read(min(left,65536))
                if not x: break
                s.wfile.write(x);left-=len(x)
    def run(s):
        u=urlparse(s.path);q={k:v[0] for k,v in parse_qs(u.query).items()}
        if u.path.startswith('/media/'): return s.media(u.path[7:])
        c=db()
        try:
            with c: r=s.api(c,u.path,q)
            s.out(200,r)
        except Err as e: s.out(400,{'error':str(e)})
        except (KeyError,ValueError,TypeError,AttributeError): s.out(400,{'error':'неверный запрос'})
        finally: c.close()
    def api(s,c,path,q):
        n=int(s.headers.get('Content-Length') or 0)
        if not 0<=n<=50*2**20: raise Err('Файл больше 50 МБ')
        token=s.headers.get('Authorization','')
        row=c.execute('select uid from sessions where token=?',(token,)).fetchone()
        me=row['uid'] if row else None
        if path=='/upload':
            if not me: raise Err('Войдите заново')
            ext=TYPES.get(s.headers.get('Content-Type'))
            if not ext or q['kind'] not in('story','post'): raise Err('Нужно фото или видео (jpg, png, webp, mp4, webm)')
            name=secrets.token_hex(16)+'.'+ext
            with open('media/'+name,'wb') as f:
                while n:
                    x=s.rfile.read(min(n,65536))
                    if not x: raise Err('Загрузка прервана')
                    f.write(x);n-=len(x)
            c.execute('insert into posts(uid,kind,file,caption,at) values(?,?,?,?,?)',(me,q['kind'],name,q.get('caption','')[:300],int(time.time())));return {}
        if n>20000: raise Err('Слишком длинный запрос')
        d=json.loads(s.rfile.read(n) or b'{}')
        if path in('/register','/login'):
            name=d['name'].strip().lower();p=d['password']
            if path=='/register':
                if not re.fullmatch(r'[a-zа-яё0-9_]{3,20}',name): raise Err('Имя: 3–20 букв, цифр или _')
                if len(p)<6: raise Err('Пароль: минимум 6 символов')
                salt=os.urandom(16)
                try: c.execute('insert into users(name,salt,hash) values(?,?,?)',(name,salt,pw(p,salt)))
                except sqlite3.IntegrityError: raise Err('Имя занято')
            x=c.execute('select * from users where name=?',(name,)).fetchone()
            if not x or not hmac.compare_digest(x['hash'],pw(p,x['salt'])): raise Err('Неверное имя или пароль')
            t=secrets.token_hex(24);c.execute('insert into sessions values(?,?)',(t,x['id']));return {'token':t,'id':x['id'],'name':name}
        if not me: raise Err('Войдите заново')
        rows=lambda sql,*a:[dict(r) for r in c.execute(sql,a)]
        if path=='/logout': c.execute('delete from sessions where token=?',(token,));return {}
        if path=='/users': return rows('''select id,name,(select text from messages where (src=u.id and dst=?1) or (src=?1 and dst=u.id) order by id desc limit 1) last
            from users u where id!=?1 and instr(name,?2) order by last is null,name limit 100''',me,q.get('q','').lower())
        if path=='/messages' and s.command=='GET':
            return rows('select * from messages where id>?3 and ((src=?1 and dst=?2) or (src=?2 and dst=?1)) order by id',me,int(q['peer']),int(q.get('after',0)))
        if path=='/messages':
            t=d['text'].strip()[:4000]
            if t: c.execute('insert into messages(src,dst,text,at) values(?,?,?,?)',(me,int(d['peer']),t,int(time.time())))
            return {}
        if path in('/feed','/stories'):
            w="p.kind='post'" if path=='/feed' else "p.kind='story' and p.at>%d"%(time.time()-86400)
            return rows(f'''select p.id,p.file,p.caption,u.name,(select count(*) from likes where post=p.id) likes,
            exists(select 1 from likes where post=p.id and uid=?) liked,(select count(*) from comments where post=p.id) comments
            from posts p join users u on u.id=p.uid where {w} order by p.id desc limit 50''',me)
        if path=='/like':
            a=(int(d['post']),me)
            if not c.execute('delete from likes where post=? and uid=?',a).rowcount: c.execute('insert into likes values(?,?)',a)
            return {}
        if path=='/comments': return rows('select u.name,m.text from comments m join users u on u.id=m.uid where post=? order by m.id',int(q['post']))
        if path=='/comment':
            t=d['text'].strip()[:500]
            if t: c.execute('insert into comments(post,uid,text) values(?,?,?)',(int(d['post']),me,t))
            return {}
        raise Err('неизвестный адрес')
if __name__=='__main__':
    port=int(os.environ.get('PORT',8000));print('Сервер запущен, порт',port)
    ThreadingHTTPServer(('0.0.0.0',port),H).serve_forever()
