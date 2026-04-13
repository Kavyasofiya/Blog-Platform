const express = require('express');
const mysql = require('mysql2');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

// Database connection
const db = mysql.createPool({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
}).promise();

// Test database connection
async function testConnection() {
    try {
        await db.query('SELECT 1');
        console.log('✅ MySQL connected successfully');
    } catch (error) {
        console.error('❌ MySQL connection failed:', error.message);
    }
}
testConnection();

// ========== AUTH ROUTES ==========

// Register
app.post('/api/register', async (req, res) => {
    try {
        const { username, email, password } = req.body;
        const hashedPassword = await bcrypt.hash(password, 10);
        
        await db.query(
            'INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
            [username, email, hashedPassword]
        );
        
        res.status(201).json({ message: 'User created successfully' });
    } catch (error) {
        res.status(400).json({ error: error.message });
    }
});

// Login
app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;
        
        const [users] = await db.query('SELECT * FROM users WHERE email = ?', [email]);
        
        if (users.length === 0) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        
        const user = users[0];
        const validPassword = await bcrypt.compare(password, user.password);
        
        if (!validPassword) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        
        const token = jwt.sign(
            { userId: user.id, username: user.username },
            process.env.JWT_SECRET,
            { expiresIn: '24h' }
        );
        
        res.json({ token, userId: user.id, username: user.username });
    } catch (error) {
        res.status(400).json({ error: error.message });
    }
});

// Middleware to verify token
function authenticateToken(req, res, next) {
    const authHeader = req.headers['authorization'];
    const token = authHeader && authHeader.split(' ')[1];
    
    if (!token) {
        return res.status(401).json({ error: 'Access denied' });
    }
    
    jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
        if (err) return res.status(403).json({ error: 'Invalid token' });
        req.user = user;
        next();
    });
}

// ========== POST ROUTES ==========

// Get all posts
app.get('/api/posts', async (req, res) => {
    try {
        const [posts] = await db.query(`
            SELECT p.*, COUNT(c.id) as comment_count 
            FROM posts p 
            LEFT JOIN comments c ON p.id = c.post_id 
            GROUP BY p.id 
            ORDER BY p.created_at DESC
        `);
        res.json(posts);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Get single post with comments
app.get('/api/posts/:id', async (req, res) => {
    try {
        const [posts] = await db.query('SELECT * FROM posts WHERE id = ?', [req.params.id]);
        
        if (posts.length === 0) {
            return res.status(404).json({ error: 'Post not found' });
        }
        
        const [comments] = await db.query(
            'SELECT * FROM comments WHERE post_id = ? ORDER BY created_at DESC',
            [req.params.id]
        );
        
        res.json({ post: posts[0], comments });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Create post
app.post('/api/posts', authenticateToken, async (req, res) => {
    try {
        const { title, content } = req.body;
        
        const [result] = await db.query(
            'INSERT INTO posts (title, content, author_id, author_name) VALUES (?, ?, ?, ?)',
            [title, content, req.user.userId, req.user.username]
        );
        
        const [newPost] = await db.query('SELECT * FROM posts WHERE id = ?', [result.insertId]);
        res.status(201).json(newPost[0]);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Update post
app.put('/api/posts/:id', authenticateToken, async (req, res) => {
    try {
        const [posts] = await db.query('SELECT * FROM posts WHERE id = ?', [req.params.id]);
        
        if (posts.length === 0) {
            return res.status(404).json({ error: 'Post not found' });
        }
        
        const post = posts[0];
        
        if (post.author_id !== req.user.userId) {
            return res.status(403).json({ error: 'Unauthorized' });
        }
        
        await db.query(
            'UPDATE posts SET title = ?, content = ? WHERE id = ?',
            [req.body.title, req.body.content, req.params.id]
        );
        
        const [updatedPost] = await db.query('SELECT * FROM posts WHERE id = ?', [req.params.id]);
        res.json(updatedPost[0]);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Delete post
app.delete('/api/posts/:id', authenticateToken, async (req, res) => {
    try {
        const [posts] = await db.query('SELECT * FROM posts WHERE id = ?', [req.params.id]);
        
        if (posts.length === 0) {
            return res.status(404).json({ error: 'Post not found' });
        }
        
        const post = posts[0];
        
        if (post.author_id !== req.user.userId) {
            return res.status(403).json({ error: 'Unauthorized' });
        }
        
        await db.query('DELETE FROM posts WHERE id = ?', [req.params.id]);
        res.json({ message: 'Post deleted successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// ========== COMMENT ROUTES ==========

// Create comment
app.post('/api/posts/:postId/comments', authenticateToken, async (req, res) => {
    try {
        const [result] = await db.query(
            'INSERT INTO comments (content, author_id, author_name, post_id) VALUES (?, ?, ?, ?)',
            [req.body.content, req.user.userId, req.user.username, req.params.postId]
        );
        
        const [newComment] = await db.query('SELECT * FROM comments WHERE id = ?', [result.insertId]);
        res.status(201).json(newComment[0]);
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

// Delete comment
app.delete('/api/comments/:id', authenticateToken, async (req, res) => {
    try {
        const [comments] = await db.query('SELECT * FROM comments WHERE id = ?', [req.params.id]);
        
        if (comments.length === 0) {
            return res.status(404).json({ error: 'Comment not found' });
        }
        
        const comment = comments[0];
        
        if (comment.author_id !== req.user.userId) {
            return res.status(403).json({ error: 'Unauthorized' });
        }
        
        await db.query('DELETE FROM comments WHERE id = ?', [req.params.id]);
        res.json({ message: 'Comment deleted successfully' });
    } catch (error) {
        res.status(500).json({ error: error.message });
    }
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
    console.log(`🚀 Server running on port ${PORT}`);
});