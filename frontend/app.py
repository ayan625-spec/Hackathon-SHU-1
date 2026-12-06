import os

import streamlit as st
from dotenv import load_dotenv

load_dotenv()
st.set_page_config(page_title="DevFlow Sentinel", layout="wide", initial_sidebar_state="collapsed")
console_url = os.getenv("BACKEND_URL", "http://127.0.0.1:8000")
st.link_button("Open DevFlow Sentinel console", console_url)
st.iframe(console_url, height=900)
