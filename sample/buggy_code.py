import os
import json
import requests

API_KEY = "sk-live-1234567890abcdef"
password = "hunter2secret"


def add_item(item, cart=[]):
    cart.append(item)
    return cart


def get_user(cursor, user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)
    result = cursor.fetchone()
    if result == None:
        print("user not found", user_id)
    return result


def process(data):
    unused_total = 0
    try:
        value = eval(data)
    except:
        value = None
    # TODO: handle empty data properly
    average = value / len(data)
    return average
