import socketio
import time

sio = socketio.Client()

@sio.event
def connect():
    print("Connected to server!")

@sio.on('newresult', namespace='/test')
def on_message(data):
    # Simply keep connection alive
    pass

def main():
    print("Initiating socket connection to keep sniffer alive...")
    sio.connect('http://127.0.0.1:5000', namespaces=['/test'])
    print("Listening for 15 seconds while traffic generates...")
    time.sleep(15)
    sio.disconnect()
    print("Disconnected.")

if __name__ == '__main__':
    main()
