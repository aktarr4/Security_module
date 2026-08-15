-- SheMart Simple Database Schema - Security Focused
-- Core tables with essential security features

-- Enable foreign key constraints
PRAGMA foreign_keys = ON;

-- Drop existing tables if they exist (for fresh setup)
DROP TABLE IF EXISTS security_logs;
DROP TABLE IF EXISTS cart_items;
DROP TABLE IF EXISTS reviews;
DROP TABLE IF EXISTS order_items;
DROP TABLE IF EXISTS orders;
DROP TABLE IF EXISTS products;
DROP TABLE IF EXISTS users;

-- Users table with security focus
CREATE TABLE users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    first_name TEXT NOT NULL,
    last_name TEXT NOT NULL,
    email TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL, -- Will store hash:salt format
    user_role TEXT NOT NULL DEFAULT 'customer' CHECK (user_role IN ('customer', 'seller', 'admin')),
    email_verified BOOLEAN DEFAULT FALSE,
    account_locked BOOLEAN DEFAULT FALSE,
    failed_login_attempts INTEGER DEFAULT 0,
    last_login TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Products table (simplified)
CREATE TABLE products (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    description TEXT,
    price DECIMAL(10, 2) NOT NULL,
    category TEXT NOT NULL,
    stock_quantity INTEGER DEFAULT 0,
    image_url TEXT,
    seller_id INTEGER NOT NULL,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (seller_id) REFERENCES users (id) ON DELETE CASCADE
);

-- Orders table (simplified)
CREATE TABLE orders (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    total_amount DECIMAL(10, 2) NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'processing', 'shipped', 'delivered', 'cancelled')),
    shipping_address TEXT NOT NULL,
    payment_method TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

-- Order items table
CREATE TABLE order_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    order_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    quantity INTEGER NOT NULL,
    price DECIMAL(10, 2) NOT NULL,
    FOREIGN KEY (order_id) REFERENCES orders (id) ON DELETE CASCADE,
    FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE
);

-- Cart items table
CREATE TABLE cart_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    quantity INTEGER NOT NULL DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    UNIQUE(user_id, product_id)
);

-- Reviews table (simplified)
CREATE TABLE reviews (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    product_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    rating INTEGER NOT NULL CHECK (rating >= 1 AND rating <= 5),
    comment TEXT,
    is_verified_purchase BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    UNIQUE(product_id, user_id)
);

-- Review images table - allows multiple images per review
CREATE TABLE review_images (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    review_id INTEGER NOT NULL,
    image_url TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (review_id) REFERENCES reviews (id) ON DELETE CASCADE
);

-- Security logs table for audit trail
CREATE TABLE security_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER,
    event_type TEXT NOT NULL,
    details TEXT, -- JSON formatted details
    ip_address TEXT,
    user_agent TEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE SET NULL
);

-- Audit logs table for admin actions and important events
CREATE TABLE audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    admin_id INTEGER,
    action_type TEXT NOT NULL,
    target_type TEXT NOT NULL, -- 'user', 'product', 'order', etc.
    target_id INTEGER,
    details TEXT, -- JSON formatted details
    ip_address TEXT,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (admin_id) REFERENCES users (id) ON DELETE SET NULL
);

-- Wishlist table
CREATE TABLE wishlist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    product_id INTEGER NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE,
    FOREIGN KEY (product_id) REFERENCES products (id) ON DELETE CASCADE,
    UNIQUE(user_id, product_id)
);

-- Create indexes for performance and security
CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_role ON users(user_role);
CREATE INDEX idx_products_seller ON products(seller_id);
CREATE INDEX idx_products_category ON products(category);
CREATE INDEX idx_products_active ON products(is_active);
CREATE INDEX idx_orders_user ON orders(user_id);
CREATE INDEX idx_orders_status ON orders(status);
CREATE INDEX idx_cart_user ON cart_items(user_id);
CREATE INDEX idx_reviews_product ON reviews(product_id);
CREATE INDEX idx_reviews_user ON reviews(user_id);
CREATE INDEX idx_review_images_review ON review_images(review_id);
CREATE INDEX idx_security_logs_user ON security_logs(user_id);
CREATE INDEX idx_security_logs_event ON security_logs(event_type);
CREATE INDEX idx_security_logs_timestamp ON security_logs(timestamp);
CREATE INDEX idx_audit_logs_admin ON audit_logs(admin_id);
CREATE INDEX idx_audit_logs_action ON audit_logs(action_type);
CREATE INDEX idx_audit_logs_target ON audit_logs(target_type, target_id);
CREATE INDEX idx_audit_logs_timestamp ON audit_logs(timestamp);
CREATE INDEX idx_wishlist_user ON wishlist(user_id);
CREATE INDEX idx_wishlist_product ON wishlist(product_id);

-- Insert sample secure data
INSERT INTO users (first_name, last_name, email, password, user_role) VALUES
('Admin', 'User', 'admin@shemart.com', 'e96ecdfd3911b4ce1404b1de8286ef41db2836a2f38e86046a3d296a80d66476:a1b2c3d4e5f6', 'admin'),
('John', 'Doe', 'john@example.com', 'cad6041b933ef0bbdb17e649fc361ecff0739f9b205d35a7eb3c28979e112c75:s1a2l3t4', 'customer'),
('Jane', 'Smith', 'jane@example.com', '101b15f8fbd07fe39abb53981dde63bc5628660cff127360da5889ac28d8d0c7:s5a6l7t8', 'seller'),
('Bob', 'Wilson', 'bob@example.com', '7a72f17f1414f9de2643128f185a64b5496dd33b6bee7bee71cf7ba7aabe3833:s9a0l1t2', 'customer'),
('Sarah', 'Johnson', 'sarah@example.com', 'b138f1aa3382f250206bcd7632f017f1a547bf82e8380fda85ff0380be10c21b:s3a4l5t6', 'seller'),
('Emily', 'Chen', 'emily@example.com', '7e5cf4f8c2e02d29c9f31gc6b9c04f80f5fceg1g9cb8f64dc18c6g6ee6b9g2g8:s7a8l9t0', 'seller'),
('Michael', 'Brown', 'michael@example.com', '8f6dg5g9d3f13e30d0g42hd7c0d15g91g6gdfh2h0dc9g75ed29d7h7ff7c0h3h9:s1b2l3t4', 'seller'),
('Lisa', 'Martinez', 'lisa@example.com', '9g7eh6h0e4g24f41e1h53ie8d1e26h02h7hegi3i1ed0h86fe30e8i8gg8d1i4i0:s5b6l7t8', 'seller');

INSERT INTO products (name, description, price, category, stock_quantity, image_url, seller_id) VALUES
-- Mixed products from different sellers
('Elegant Abaya', 'Traditional modest wear with elegant design and premium fabric', 79.99, 'Fashion', 18, '/static/product_images/Abaya.jpg', 3),
('Cupcake Bag', 'Adorable cupcake-shaped bag, fun and unique fashion statement', 44.99, 'Fashion', 18, '/static/product_images/Cupcake_bag.jpg', 6),
('Ceramic Flower Vase', 'Handcrafted decorative vase perfect for fresh or dried flowers', 34.99, 'Home & Garden', 20, '/static/product_images/Flower_vase.jpg', 7),
('Pink Bow Heels', 'Stylish pink heels with elegant bow detail, perfect for special occasions', 64.99, 'Fashion', 22, '/static/product_images/Bow_heels.jpg', 3),
('Heart Candle', 'Romantic heart-shaped scented candle, perfect gift for loved ones', 16.99, 'Home & Garden', 40, '/static/product_images/Heart_candle.jpg', 8),
('Gold Pink Bangles', 'Beautiful gold and pink bangles set, perfect accessory for any outfit', 39.99, 'Fashion', 35, '/static/product_images/Gold_pink_bangles.jpg', 5),
('Pearl Heels', 'Sophisticated pearl-accented heels for elegant events', 94.99, 'Fashion', 12, '/static/product_images/Pearl_heels.jpg', 3),
('Premium Lipstick', 'Long-lasting matte finish lipstick in rich vibrant color', 24.99, 'Beauty', 50, '/static/product_images/Lipstick.jpg', 6),
('Flower Mirror', 'Decorative mirror with beautiful floral frame design', 54.99, 'Home & Garden', 16, '/static/product_images/Flower_mirror .jpg', 7),
('Traditional Desi Outfit', 'Authentic traditional clothing with intricate embroidery', 129.99, 'Fashion', 15, '/static/product_images/Desi_outfit.jpg', 3),
('Bow Coffee Mug', 'Elegant coffee mug with bow design, perfect for your morning brew', 19.99, 'Home & Garden', 40, '/static/product_images/Bow_coffeeMug.jpg', 8),
('Crystal Bow Stone Heels', 'Luxury beige heels featuring bow and crystal stone embellishments', 89.99, 'Fashion', 15, '/static/product_images/Bow_stone_heels.jpg', 5),
('Floral Summer Dress', 'Beautiful floral print dress perfect for summer occasions', 59.99, 'Fashion', 30, '/static/product_images/Foral_dress.jpg', 3),
('Room Freshener', 'Premium room freshener with long-lasting natural fragrance', 19.99, 'Home & Garden', 45, '/static/product_images/Room_freshner.jpg', 8),
('Shoulder Bag', 'Premium leather shoulder bag with spacious compartments', 89.99, 'Fashion', 25, '/static/product_images/Shoulder_Bag.jpg', 6),
('Heart Mirror', 'Charming heart-shaped mirror, perfect for vanity or wall decor', 39.99, 'Home & Garden', 24, '/static/product_images/heart_mirror.jpg', 7),
('Elegant Long Dress', 'Floor-length elegant dress for formal events and special occasions', 119.99, 'Fashion', 20, '/static/product_images/Long_dress.jpg', 3),
('Elegant Necklace', 'Stunning statement necklace with intricate design, perfect for formal occasions', 54.99, 'Fashion', 28, '/static/product_images/Neclace.jpg', 5),
('Sweet Perfume', 'Delicate floral fragrance with sweet notes, long-lasting', 79.99, 'Beauty', 30, '/static/product_images/Sweet_Perfume.jpg', 6),
('Rose Lamp', 'Beautiful rose-shaped decorative lamp with ambient lighting', 49.99, 'Home & Garden', 18, '/static/product_images/Rose_lamp.jpg', 7),
('Sweet Candle', 'Aromatic candle with sweet vanilla fragrance for relaxation', 14.99, 'Home & Garden', 38, '/static/product_images/Sweat_candle.jpg', 8),
('Classic Watch', 'Timeless elegant watch with premium leather strap and precise movement', 149.99, 'Fashion', 15, '/static/product_images/Watch.jpg', 5),
('Vintage Telephone', 'Vintage-style rotary telephone, functional and decorative', 69.99, 'Home & Garden', 10, '/static/product_images/Classic_telephone.jpg', 7),
('Flower Bow Cup', 'Delicate tea cup with flower and bow pattern', 22.99, 'Home & Garden', 32, '/static/product_images/Flower_bow_cup.jpg', 8),
('Butterfly Book Holder', 'Elegant butterfly-themed bookends, perfect for organizing your shelf', 29.99, 'Home & Garden', 22, '/static/product_images/Butterfly_book_holder.jpg', 7),
('Tea Cup Set', 'Set of 2 elegant tea cups with matching saucers', 34.99, 'Home & Garden', 28, '/static/product_images/Tea_cup.jpg', 8),
('Leather Journal', 'Handcrafted leather-bound writing journal with quality paper', 29.99, 'Stationery', 35, '/static/product_images/Journal.jpg', 8);

-- Sample orders
INSERT INTO orders (user_id, total_amount, status, shipping_address, payment_method) VALUES
(2, 89.99, 'delivered', '123 Main St, City, Country', 'credit_card'),
(4, 154.98, 'shipped', '456 Oak Ave, Town, Country', 'paypal');

INSERT INTO order_items (order_id, product_id, quantity, price) VALUES
(1, 1, 1, 89.99),
(2, 2, 1, 59.99),
(2, 7, 1, 149.99);

-- Sample reviews
INSERT INTO reviews (product_id, user_id, rating, comment, is_verified_purchase) VALUES
(1, 2, 5, 'Excellent quality handbag! Very satisfied with the purchase.', TRUE),
(2, 4, 4, 'Beautiful dress, fits perfectly. Great for summer events.', FALSE),
(7, 2, 5, 'Amazing fragrance that lasts all day. Highly recommended!', FALSE);