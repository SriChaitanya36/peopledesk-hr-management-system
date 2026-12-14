require('dotenv').config();

const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const path = require('path');
const db = require('./database');

const app = express();

const PORT = process.env.PORT || 3000;

const {
    ADMIN_USERNAME,
    ADMIN_PASSWORD,
    SESSION_SECRET
} = process.env;

const isProduction =
    process.env.NODE_ENV === 'production';

// Environment validation
if (!ADMIN_USERNAME || !ADMIN_PASSWORD || !SESSION_SECRET) {
    throw new Error('Configure .env first');
}

// Security configuration
if (isProduction) {
    app.set('trust proxy', 1);
}

app.use(helmet());

app.use(express.json({
    limit: '32kb'
}));

// Login rate limiter
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 5,
    skipSuccessfulRequests: true,
    message: {
        error: 'Too many login attempts. Try again later.'
    }
});

// Session configuration
app.use(session({
    secret: SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: isProduction,
        sameSite: 'strict',
        maxAge: 3600000
    }
}));

// Create or update admin account
const hash = bcrypt.hashSync(ADMIN_PASSWORD, 12);

db.prepare(`
    INSERT INTO admins(username, password)
    VALUES (?, ?)
    ON CONFLICT(username)
    DO UPDATE SET password = excluded.password
`).run(ADMIN_USERNAME, hash);

// Serve frontend
app.use(express.static(
    path.join(__dirname, 'public')
));

// Health check API
app.get('/api/health', (req, res) => {
    db.prepare('SELECT 1').get();

    res.json({
        status: 'success',
        message: 'HR Management System API is running',
        database: 'Connected'
    });
});

// Admin login
app.post('/api/login', loginLimiter, (req, res) => {

    const username = String(req.body.username || '');
    const password = String(req.body.password || '');

    const admin = db.prepare(`
        SELECT * FROM admins WHERE username = ?
    `).get(username);

    if (!admin || !bcrypt.compareSync(password, admin.password)) {
        return res.status(401).json({
            error: 'Invalid credentials'
        });
    }

    req.session.regenerate(error => {

        if (error) {
            return res.status(500).json({
                error: 'Login failed'
            });
        }

        req.session.user = admin.username;

        req.session.save(error => {
            if (error) {
                return res.status(500).json({
                    error: 'Session could not be saved'
                });
            }

            res.json({ ok: true });
        });
    });
});

// Authentication middleware
app.use('/api', (req, res, next) => {

    if (!req.session.user) {
        return res.status(401).json({
            error: 'Login required'
        });
    }

    next();
});

// Logout
app.post('/api/logout', (req, res) => {

    req.session.destroy(error => {

        if (error) {
            return res.status(500).json({
                error: 'Logout failed'
            });
        }

        res.clearCookie('connect.sid');

        res.json({ ok: true });
    });
});

// Get all employees
app.get('/api/employees', (req, res) => {

    const employees = db.prepare(`
        SELECT * FROM employees
        ORDER BY id DESC
    `).all();

    res.json(employees);
});

// Employee input validation
function values(body) {

    const fields = [
        'emp_id',
        'name',
        'email',
        'department',
        'position'
    ];

    const data = fields.map(key =>
        String(body[key] || '').trim()
    );

    const salary = Number(body.salary);

    if (
        data.some(value => !value) ||
        !Number.isFinite(salary) ||
        salary < 0 ||
        body.salary === '' ||
        body.salary == null
    ) {
        throw new Error('Invalid employee details');
    }

    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(data[2])) {
        throw new Error('Invalid email');
    }

    return [...data, salary];
}

// Add employee
app.post('/api/employees', (req, res) => {

    db.prepare(`
        INSERT INTO employees
        (emp_id, name, email, department, position, salary)
        VALUES (?, ?, ?, ?, ?, ?)
    `).run(...values(req.body));

    res.json({ ok: true });
});

// Update employee
app.put('/api/employees/:id', (req, res) => {

    const result = db.prepare(`
        UPDATE employees
        SET emp_id = ?,
            name = ?,
            email = ?,
            department = ?,
            position = ?,
            salary = ?
        WHERE id = ?
    `).run(
        ...values(req.body),
        Number(req.params.id)
    );

    if (!result.changes) {
        return res.status(404).json({
            error: 'Employee not found'
        });
    }

    res.json({ ok: true });
});

// Delete employee
app.delete('/api/employees/:id', (req, res) => {

    const result = db.prepare(`
        DELETE FROM employees WHERE id = ?
    `).run(Number(req.params.id));

    if (!result.changes) {
        return res.status(404).json({
            error: 'Employee not found'
        });
    }

    res.json({ ok: true });
});

// Get attendance records
app.get('/api/attendance', (req, res) => {

    const attendance = db.prepare(`
        SELECT a.*, e.name
        FROM attendance a
        JOIN employees e
        ON e.id = a.employee_id
        ORDER BY a.date DESC
    `).all();

    res.json(attendance);
});

// Save attendance
app.post('/api/attendance', (req, res) => {

    const body = req.body;

    if (!/^\d{4}-\d{2}-\d{2}$/.test(body.date)) {
        throw new Error('Invalid date');
    }

    const employeeId = Number(body.employee_id);

    if (!Number.isInteger(employeeId) || employeeId < 1) {
        throw new Error('Invalid employee');
    }

    const status = String(body.status || '').trim();

    if (!status || status.length > 30) {
        throw new Error('Invalid attendance status');
    }

    const existing = db.prepare(`
        SELECT employee_id FROM attendance
        WHERE employee_id = ? AND date = ?
    `).get(employeeId, body.date);

    if (existing) {

        db.prepare(`
            UPDATE attendance
            SET status = ?
            WHERE employee_id = ? AND date = ?
        `).run(status, employeeId, body.date);

    } else {

        db.prepare(`
            INSERT INTO attendance
            (employee_id, date, status)
            VALUES (?, ?, ?)
        `).run(employeeId, body.date, status);
    }

    res.json({ ok: true });
});

// Get performance reviews
app.get('/api/performance', (req, res) => {

    const reviews = db.prepare(`
        SELECT p.*, e.name
        FROM performance p
        JOIN employees e
        ON e.id = p.employee_id
        ORDER BY p.review_date DESC
    `).all();

    res.json(reviews);
});

// Save performance review
app.post('/api/performance', (req, res) => {

    const body = req.body;

    const rating = Number(body.rating);
    const employeeId = Number(body.employee_id);

    if (
        !Number.isInteger(employeeId) ||
        employeeId < 1 ||
        !Number.isInteger(rating) ||
        rating < 1 ||
        rating > 5 ||
        !/^\d{4}-\d{2}-\d{2}$/.test(body.review_date)
    ) {
        throw new Error('Invalid review details');
    }

    db.prepare(`
        INSERT INTO performance
        (employee_id, review_date, rating, feedback)
        VALUES (?, ?, ?, ?)
    `).run(
        employeeId,
        body.review_date,
        rating,
        String(body.feedback || '').trim()
    );

    res.json({ ok: true });
});

// Unknown API routes
app.use('/api', (req, res) => {

    res.status(404).json({
        error: 'API endpoint not found'
    });
});

// Error handling
app.use((error, req, res, next) => {

    console.error(error.message);

    if (res.headersSent) {
        return next(error);
    }

    res.status(400).json({
        error: 'Invalid or duplicate record. Check your inputs.'
    });
});

// Start server
app.listen(PORT, '0.0.0.0', () => {

    console.log(`HR system ready on port ${PORT}`);

});
