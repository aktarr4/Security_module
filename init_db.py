#!/usr/bin/env python3
"""
Simple Database Initialization for SheMart Security-Focused Platform
"""

import sqlite3
import os

def get_db_connection():
    """Establish connection to the database"""
    conn = sqlite3.connect('database.db')
    conn.row_factory = sqlite3.Row
    return conn

def init_simple_database():
    """Initialize the simplified database"""
    try:
        # Remove existing database
        if os.path.exists('database.db'):
            os.remove('database.db')
            
        # Create new database
        connection = sqlite3.connect('database.db')
        
        # Execute schema
        with open('schema.sql') as f:
            connection.executescript(f.read())
        
        connection.close()
        print("✅ Simple database initialized successfully!")
        print("📊 Database: database.db")
        print("🔒 Security tables created")
        print("👥 Sample users added")
        print("📦 Sample products added")
        
    except Exception as e:
        print(f"❌ Database initialization failed: {e}")

if __name__ == '__main__':
    init_simple_database()