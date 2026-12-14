require('dotenv').config();
const express=require('express'), session=require('express-session'), bcrypt=require('bcryptjs'), db=require('./database'), path=require('path');
const app=express(); const {ADMIN_USERNAME,ADMIN_PASSWORD,SESSION_SECRET}=process.env;
if(!ADMIN_USERNAME||!ADMIN_PASSWORD||!SESSION_SECRET) throw Error('Configure .env first');
const hash=bcrypt.hashSync(ADMIN_PASSWORD,12); db.prepare('INSERT INTO admins(username,password) VALUES(?,?) ON CONFLICT(username) DO UPDATE SET password=excluded.password').run(ADMIN_USERNAME,hash);
app.use(express.json({limit:'32kb'})); app.use(session({secret:SESSION_SECRET,resave:false,saveUninitialized:false,cookie:{httpOnly:true,sameSite:'strict',maxAge:3600000}}));
app.use(express.static(path.join(__dirname,'public')));
app.get('/api/health',(q,r)=>r.json({status:'success',database:'Connected'}));
app.post('/api/login',(q,r)=>{const a=db.prepare('SELECT * FROM admins WHERE username=?').get(String(q.body.username||'')); if(!a||!bcrypt.compareSync(String(q.body.password||''),a.password))return r.status(401).json({error:'Invalid credentials'}); q.session.regenerate(e=>{if(e)return r.sendStatus(500);q.session.user=a.username;r.json({ok:true});});});
app.use('/api',(q,r,n)=>q.session.user?n():r.status(401).json({error:'Login required'}));
app.post('/api/logout',(q,r)=>q.session.destroy(()=>r.json({ok:true})));
app.get('/api/employees',(q,r)=>r.json(db.prepare('SELECT * FROM employees ORDER BY id DESC').all()));
function values(b){const v=['emp_id','name','email','department','position'].map(k=>String(b[k]||'').trim());const s=Number(b.salary);if(!v[0]||!v[1]||!v[3]||!v[4]||b.salary===''||!Number.isFinite(s)||s<0)throw Error('Invalid employee details');return [...v,s];}
app.post('/api/employees',(q,r)=>{db.prepare('INSERT INTO employees(emp_id,name,email,department,position,salary) VALUES(?,?,?,?,?,?)').run(...values(q.body));r.json({ok:true});});
app.put('/api/employees/:id',(q,r)=>{db.prepare('UPDATE employees SET emp_id=?,name=?,email=?,department=?,position=?,salary=? WHERE id=?').run(...values(q.body),Number(q.params.id));r.json({ok:true});});
app.delete('/api/employees/:id',(q,r)=>{db.prepare('DELETE FROM employees WHERE id=?').run(Number(q.params.id));r.json({ok:true});});
app.get('/api/attendance',(q,r)=>r.json(db.prepare('SELECT a.*,e.name FROM attendance a JOIN employees e ON e.id=a.employee_id ORDER BY date DESC').all()));
app.post('/api/attendance',(q,r)=>{const b=q.body;if(!/^\d{4}-\d{2}-\d{2}$/.test(b.date))throw Error('Invalid date');db.prepare('INSERT INTO attendance(employee_id,date,status) VALUES(?,?,?) ON CONFLICT(employee_id,date) DO UPDATE SET status=excluded.status').run(Number(b.employee_id),b.date,b.status);r.json({ok:true});});
app.get('/api/performance',(q,r)=>r.json(db.prepare('SELECT p.*,e.name FROM performance p JOIN employees e ON e.id=p.employee_id ORDER BY review_date DESC').all()));
app.post('/api/performance',(q,r)=>{const b=q.body;if(!/^\d{4}-\d{2}-\d{2}$/.test(b.review_date)||!Number.isInteger(Number(b.rating)))throw Error('Invalid review');db.prepare('INSERT INTO performance(employee_id,rating,feedback,review_date) VALUES(?,?,?,?)').run(Number(b.employee_id),Number(b.rating),String(b.feedback||''),b.review_date);r.json({ok:true});});
app.use((e,q,r,n)=>r.status(400).json({error:'Invalid or duplicate record. Check your inputs.'}));
const PORT = process.env.PORT || 3000;

app.listen(PORT, '0.0.0.0', () => {
    console.log(`HR system ready on port ${PORT}`);
});