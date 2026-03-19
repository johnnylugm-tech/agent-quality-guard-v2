#!/usr/bin/env python3
"""
測試範例 - 有問題的程式碼
"""

# 問題1: API Key 硬編碼
API_KEY = "sk-1234567890abcdefghijklmnopqrstuvwxyz"

# 問題2: 密碼硬編碼
def login(username, password="admin123"):
    # 問題3: SQL Injection
    query = f"SELECT * FROM users WHERE username = '{username}'"
    
    # 問題4: Command Injection
    import os
    os.system("ls -la " + username)
    
    # 問題5: eval
    eval(username)
    
    return True

# 問題6: 巢狀迴圈
def matrix_multiply(a, b):
    result = []
    for i in range(len(a)):
        row = []
        for j in range(len(b[0])):
            total = 0
            for k in range(len(b)):
                total += a[i][k] * b[k][j]
            row.append(total)
        result.append(row)
    return result

# 問題7: 空的 except
try:
    x = 1/0
except:
    pass

# TODO: 優化這個函數
def process_data(data):
    print("Processing...")
    return data

# 問題8: 過多參數
def create_user(name, email, phone, address, city, country, zipcode, age, gender, occupation):
    return {"name": name}
