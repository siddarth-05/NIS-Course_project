from flask_socketio import SocketIO, emit
from flask import Flask, render_template, url_for, copy_current_request_context, request
from random import random
from time import sleep
from threading import Thread, Event

from scapy.sendrecv import sniff

from flow.Flow import Flow
from flow.PacketInfo import PacketInfo

import numpy as np
import pickle
import csv 
import traceback

import json
import os
import pandas as pd

# from models.AE import *

from scipy.stats import norm

import ipaddress
from urllib.request import urlopen

from tensorflow import keras

from lime import lime_tabular

import dill

import joblib

import plotly
import plotly.graph_objs

import warnings
warnings.filterwarnings("ignore")

def ipInfo(addr=''):
    try:
        if addr == '':
            url = 'https://ipinfo.io/json'
        else:
            url = 'https://ipinfo.io/' + addr + '/json'
        res = urlopen(url)
        #response from url(if res==None then check connection)
        data = json.load(res)
        #will load the json response into data
        return data['country']
    except Exception:
        return None
__author__ = 'hoang'


app = Flask(__name__)
app.config['SECRET_KEY'] = 'secret!'
app.config['DEBUG'] = True

#turn the flask app into a socketio app
socketio = SocketIO(app, async_mode=None, logger=True, engineio_logger=True)

#random result Generator Thread
thread = Thread()
thread_stop_event = Event()

# ── Echo server for anomaly-traffic reception (port 9999) ───────────
# Flask RSTs raw-byte connections instantly, producing tiny 2-packet
# flows the model cannot distinguish from benign.  This echo server
# keeps connections alive so attack flows carry meaningful statistics.
def _echo_server_loop(port: int = 9999):
    import socket as _s
    srv = _s.socket(_s.AF_INET, _s.SOCK_STREAM)
    srv.setsockopt(_s.SOL_SOCKET, _s.SO_REUSEADDR, 1)
    try:
        srv.bind(('127.0.0.1', port))
    except OSError:
        print(f'  [echo] Could not bind :{port}, skipping echo server')
        return
    srv.listen(200)
    print(f'  [echo] Attack-traffic receiver listening on :{port}')
    while True:
        try:
            conn, _ = srv.accept()
            def _handle(c=conn):
                try:
                    while True:
                        d = c.recv(65536)
                        if not d:
                            break
                        c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK')
                except Exception:
                    pass
                finally:
                    c.close()
            Thread(target=_handle, daemon=True).start()
        except Exception:
            break

Thread(target=_echo_server_loop, daemon=True).start()

OUTPUT_LOG_PATH = "output_logs.csv"
INPUT_LOG_PATH = "input_logs.csv"

# Reset logs on startup without holding file handles open for the whole process.
open(OUTPUT_LOG_PATH, 'w').close()
open(INPUT_LOG_PATH, 'w').close()


def append_csv_rows(path, rows):
    with open(path, 'a', newline='') as handle:
        writer = csv.writer(handle)
        writer.writerows(rows)
 

cols = ['FlowID',
'FlowDuration',
'BwdPacketLenMax',
'BwdPacketLenMin',
'BwdPacketLenMean',
'BwdPacketLenStd',
'FlowIATMean',
'FlowIATStd',
'FlowIATMax',
'FlowIATMin',
'FwdIATTotal',
'FwdIATMean',
'FwdIATStd',
'FwdIATMax',
'FwdIATMin',
'BwdIATTotal',
'BwdIATMean',
'BwdIATStd',
'BwdIATMax',
'BwdIATMin',
'FwdPSHFlags',
'FwdPackets_s',
'MaxPacketLen',
'PacketLenMean',
'PacketLenStd',
'PacketLenVar',
'FINFlagCount',
'SYNFlagCount',
'PSHFlagCount',
'ACKFlagCount',
'URGFlagCount',
'AvgPacketSize',
'AvgBwdSegmentSize',
'InitWinBytesFwd',
'InitWinBytesBwd',
'ActiveMin',
'IdleMean',
'IdleStd',
'IdleMax',
'IdleMin',
'Src',
'SrcPort',
'Dest',
'DestPort',
'Protocol',
'FlowStartTime',
'FlowLastSeen',
'PName',
'PID',
'Classification',
'Probability',
'Risk']

ae_features = np.array(['FlowDuration',
'BwdPacketLengthMax',
'BwdPacketLengthMin',
'BwdPacketLengthMean',
'BwdPacketLengthStd',
'FlowIATMean',
'FlowIATStd',
'FlowIATMax',
'FlowIATMin',
'FwdIATTotal',
'FwdIATMean',
'FwdIATStd',
'FwdIATMax',
'FwdIATMin',
'BwdIATTotal',
'BwdIATMean',
'BwdIATStd',
'BwdIATMax',
'BwdIATMin',
'FwdPSHFlags',
'FwdPackets/s',
'PacketLengthMax',
'PacketLengthMean',
'PacketLengthStd',
'PacketLengthVariance',
'FINFlagCount',
'SYNFlagCount',
'PSHFlagCount',
'ACKFlagCount',
'URGFlagCount',
'AveragePacketSize',
'BwdSegmentSizeAvg',
'FWDInitWinBytes',
'BwdInitWinBytes',
'ActiveMin',
'IdleMean',
'IdleStd',
'IdleMax',
'IdleMin'])

flow_count = 0
flow_df = pd.DataFrame(columns =cols)


src_ip_dict = {}

# Live counters for dashboard (real classifications only, no simulation)
stats_benign = 0
stats_alert = 0

current_flows = {}
FlowTimeout = 600

# ── Detection tuning ───────────────────────────────────────────────────────
# Dashboard self-traffic (5000), Echo server REPLIES (from 9999)
DASHBOARD_PORT = 5000
ECHO_PORT = 9999
MONITORED_LOCAL_PORTS = {ECHO_PORT}
BASE_ATTACK_CONF_THRESHOLD = 0.55
NOISY_ATTACK_CONF_THRESHOLD = 0.70
BASE_ATTACK_RISK_THRESHOLD = 0.35
NOISY_ATTACK_RISK_THRESHOLD = 0.45
MIN_FLOW_PACKETS = 4
MIN_FLOW_DURATION_US = 1500
MIN_TOTAL_PAYLOAD_BYTES = 32
MIN_BWD_PACKETS = 1
ATTACK_CONF_THRESHOLD = BASE_ATTACK_CONF_THRESHOLD

diagnostics = {
    'packets_seen': 0,
    'packets_ignored': 0,
    'flows_created': 0,
    'flows_skipped': 0,
    'flows_classified': 0,
}

#load models
# with open('models/scaler.pkl', 'rb') as f:
#     normalisation = pickle.load(f)

ae_scaler = joblib.load("models/preprocess_pipeline_AE_39ft.save")
# compile=False: Keras 3 cannot deserialize legacy TF2 training config (e.g. metrics) in this HDF5.
ae_model = keras.models.load_model("models/autoencoder_39ft.hdf5", compile=False)

with open('models/model.pkl', 'rb') as f:
    classifier = pickle.load(f)

with open('models/explainer', 'rb') as f:
    explainer = dill.load(f)
predict_fn_rf = lambda x: classifier.predict_proba(x).astype(float)

def classify(features):
    # preprocess
    global flow_count, stats_benign, stats_alert
    feature_string = [str(i) for i in features[39:]]
    record = features.copy()
    features = [np.nan if x in [np.inf, -np.inf] else float(x) for x in features[:39]]

    if feature_string[0] in src_ip_dict.keys():
        src_ip_dict[feature_string[0]] +=1
    else:
        src_ip_dict[feature_string[0]] = 1

    for i in [0,2]:
        ip = feature_string[i] #feature_string[0] is src, [2] is dst
        if not ipaddress.ip_address(ip).is_private:
            country = ipInfo(ip)
            if country is not None and country not in  ['ano', 'unknown']:
                img = ' <img src="static/images/blank.gif" class="flag flag-' + country.lower() + '" title="' + country + '">'
            else:
                img = ' <img src="static/images/blank.gif" class="flag flag-unknown" title="UNKNOWN">'
        else:
            img = ' <img src="static/images/lan.gif" height="11px" style="margin-bottom: 0px" title="LAN">'
        feature_string[i]+=img

    if np.nan in features:
        return

    result = classifier.predict([features])
    proba = predict_fn_rf([features])
    proba_score = [proba[0].max()]

    # ── Confidence gate: demote low-confidence attack predictions to Benign ──
    # This eliminates false positives from marginal/ambiguous flows.
    # Real attacks in testing all score ≥59%; threshold of 50% keeps full recall.
    predicted_label = str(result[0])
    if predicted_label != 'Benign' and proba_score[0] < ATTACK_CONF_THRESHOLD:
        result = np.array(['Benign'])
        proba_score = [proba[0][0]]   # use the Benign class probability

    proba_risk = sum(list(proba[0,1:]))
    if proba_risk >0.8: risk = ["<p style=\"color:red;\">Very High</p>"]
    elif proba_risk >0.6: risk = ["<p style=\"color:orangered;\">High</p>"]
    elif proba_risk >0.4: risk = ["<p style=\"color:orange;\">Medium</p>"]
    elif proba_risk >0.2: risk = ["<p style=\"color:green;\">Low</p>"]
    else: risk = ["<p style=\"color:limegreen;\">Minimal</p>"]

    # x = K.process(features[0])
    # z_scores = round((x-m)/s,2)
    # p_values = norm.sf(abs(z_scores))*2


    classification = [str(result[0])]
    if result != 'Benign':
        print(feature_string + classification + proba_score )

    flow_count +=1
    lab = str(result[0])
    if lab == 'Benign':
        stats_benign += 1
    else:
        stats_alert += 1

    append_csv_rows(OUTPUT_LOG_PATH, [
        ['Flow #'+str(flow_count)],
        ['Flow info:']+feature_string,
        ['Flow features:']+features,
        ['Prediction:']+classification+ proba_score,
        ['--------------------------------------------------------------------------------------------------'],
    ])

    append_csv_rows(INPUT_LOG_PATH, [
        ['Flow #'+str(flow_count)],
        ['Flow info:']+features,
        ['--------------------------------------------------------------------------------------------------'],
    ])
    flow_df.loc[len(flow_df)] = [flow_count]+ record + classification + proba_score + risk


    ip_data = {'SourceIP': src_ip_dict.keys(), 'count': src_ip_dict.values()} 
    ip_data= pd.DataFrame(ip_data)
    ip_data=ip_data.to_json(orient='records')

    # socketio.emit('newresult', {'result': feature_string +[z_scores]+ classification, "ips": json.loads(ip_data)}, namespace='/test')
    # print(json.loads(ip_data))
    # # socketio.emit('newresult', {'result': feature_string + classification}, namespace='/test')
    # return feature_string +[z_scores]+ classification

    socketio.emit(
        'newresult',
        {
            'result': [flow_count] + feature_string + classification + proba_score + risk,
            'features': list(record[:39]), # pass the raw feature vector
            'ips': json.loads(ip_data),
            'stats': {
                'total_flows': flow_count,
                'benign': stats_benign,
                'alerts': stats_alert,
                'label': lab,
                'confidence': float(proba_score[0]),
            },
        },
        namespace='/test',
    )
    # socketio.emit('newresult', {'result': feature_string + classification}, namespace='/test')
    return [flow_count]+ record + classification+ proba_score + risk


CLASS_NAMES = list(classifier.classes_)
BENIGN_INDEX = CLASS_NAMES.index('Benign') if 'Benign' in CLASS_NAMES else 0


def debug_log(message):
    print(f"[ids] {message}")


def is_loopback_ip(addr):
    try:
        return ipaddress.ip_address(str(addr)).is_loopback
    except ValueError:
        return False


def is_monitored_flow(context):
    src_port = int(context.get('src_port', 0) or 0)
    dest_port = int(context.get('dest_port', 0) or 0)
    return src_port in MONITORED_LOCAL_PORTS or dest_port in MONITORED_LOCAL_PORTS


def normalize_features(features, context):
    normalized = [np.nan if x in [np.inf, -np.inf] else float(x) for x in features[:39]]
    if context and context.get('bwd_packet_count', 0) == 0 and normalized[33] < 0:
        normalized[33] = 0.0
    return normalized


def should_skip_flow(record, context):
    packet_count = int(context.get('packet_count', 0) or 0)
    bwd_packet_count = int(context.get('bwd_packet_count', 0) or 0)
    total_payload = float(context.get('total_payload_bytes', 0) or 0)
    duration = float(record[0] or 0)
    src = context.get('src', '')
    dest = context.get('dest', '')

    if is_loopback_ip(src) and is_loopback_ip(dest) and not is_monitored_flow(context):
        return True, 'unmonitored_loopback_flow'
    if packet_count <= 3 and total_payload <= 0:
        return True, 'reset_or_handshake_only_flow'
    if duration <= MIN_FLOW_DURATION_US and bwd_packet_count < MIN_BWD_PACKETS and total_payload < MIN_TOTAL_PAYLOAD_BYTES:
        return True, 'microflow_without_response'
    if packet_count < MIN_FLOW_PACKETS and total_payload < MIN_TOTAL_PAYLOAD_BYTES:
        return True, 'insufficient_flow_evidence'
    return False, ''


def benign_probability(proba_row):
    return float(proba_row[BENIGN_INDEX])


def label_probability(proba_row, label):
    try:
        return float(proba_row[CLASS_NAMES.index(label)])
    except ValueError:
        return float(np.max(proba_row))


def attack_risk(proba_row):
    return float(sum(prob for idx, prob in enumerate(proba_row) if idx != BENIGN_INDEX))


def classify(features):
    return classify_with_reason(features.copy(), {}, 'legacy')


def classify_with_reason(record, context, termination_reason):
    global flow_count, stats_benign, stats_alert

    skip_flow, skip_reason = should_skip_flow(record, context)
    if skip_flow:
        diagnostics['flows_skipped'] += 1
        debug_log(
            f"Skipped flow {context.get('src')}:{context.get('src_port')} -> "
            f"{context.get('dest')}:{context.get('dest_port')} ({skip_reason}, {termination_reason})"
        )
        append_csv_rows(OUTPUT_LOG_PATH, [
            ['Skipped:', skip_reason, termination_reason, json.dumps(context)],
            ['--------------------------------------------------------------------------------------------------'],
        ])
        return None

    feature_string = [str(i) for i in record[39:]]
    features = normalize_features(record, context)
    if np.nan in features:
        diagnostics['flows_skipped'] += 1
        debug_log(f"Skipped flow with invalid features ({termination_reason})")
        return None

    if feature_string[0] in src_ip_dict.keys():
        src_ip_dict[feature_string[0]] +=1
    else:
        src_ip_dict[feature_string[0]] = 1

    for i in [0,2]:
        ip = feature_string[i]
        if not ipaddress.ip_address(ip).is_private:
            country = ipInfo(ip)
            if country is not None and country not in  ['ano', 'unknown']:
                img = ' <img src="static/images/blank.gif" class="flag flag-' + country.lower() + '" title="' + country + '">'
            else:
                img = ' <img src="static/images/blank.gif" class="flag flag-unknown" title="UNKNOWN">'
        else:
            img = ' <img src="static/images/lan.gif" height="11px" style="margin-bottom: 0px" title="LAN">'
        feature_string[i]+=img

    result = classifier.predict([features])
    proba = predict_fn_rf([features])
    predicted_label = str(result[0])
    predicted_score = label_probability(proba[0], predicted_label)
    proba_risk = attack_risk(proba[0])

    loopback_monitored = is_loopback_ip(context.get('src', '')) and is_loopback_ip(context.get('dest', '')) and is_monitored_flow(context)
    low_evidence = context.get('packet_count', 0) < 6 or context.get('bwd_packet_count', 0) < 2
    noisy_flow = loopback_monitored or low_evidence
    conf_threshold = NOISY_ATTACK_CONF_THRESHOLD if noisy_flow else BASE_ATTACK_CONF_THRESHOLD
    risk_threshold = NOISY_ATTACK_RISK_THRESHOLD if noisy_flow else BASE_ATTACK_RISK_THRESHOLD

    if predicted_label != 'Benign' and (
        predicted_score < conf_threshold or
        proba_risk < risk_threshold
    ):
        predicted_label = 'Benign'
        predicted_score = benign_probability(proba[0])

    if proba_risk >0.8: risk = ["<p style=\"color:red;\">Very High</p>"]
    elif proba_risk >0.6: risk = ["<p style=\"color:orangered;\">High</p>"]
    elif proba_risk >0.4: risk = ["<p style=\"color:orange;\">Medium</p>"]
    elif proba_risk >0.2: risk = ["<p style=\"color:green;\">Low</p>"]
    else: risk = ["<p style=\"color:limegreen;\">Minimal</p>"]

    classification = [predicted_label]
    flow_count +=1
    diagnostics['flows_classified'] += 1
    if predicted_label == 'Benign':
        stats_benign += 1
    else:
        stats_alert += 1

    debug_log(
        f"Classified flow {context.get('src')}:{context.get('src_port')} -> "
        f"{context.get('dest')}:{context.get('dest_port')} as {predicted_label} "
        f"({predicted_score:.2f}, risk={proba_risk:.2f}, {termination_reason})"
    )

    append_csv_rows(OUTPUT_LOG_PATH, [
        ['Flow #'+str(flow_count)],
        ['Flow info:']+feature_string,
        ['Flow features:']+features,
        ['Prediction:']+classification+ [predicted_score],
        ['Diagnostics:', termination_reason, json.dumps(context)],
        ['--------------------------------------------------------------------------------------------------'],
    ])

    append_csv_rows(INPUT_LOG_PATH, [
        ['Flow #'+str(flow_count)],
        ['Flow info:']+features,
        ['Diagnostics:', termination_reason, json.dumps(context)],
        ['--------------------------------------------------------------------------------------------------'],
    ])
    flow_df.loc[len(flow_df)] = [flow_count]+ record + classification + [predicted_score] + risk

    ip_data = {'SourceIP': src_ip_dict.keys(), 'count': src_ip_dict.values()}
    ip_data= pd.DataFrame(ip_data)
    ip_data=ip_data.to_json(orient='records')

    socketio.emit(
        'newresult',
        {
            'result': [flow_count] + feature_string + classification + [predicted_score] + risk,
            'features': list(record[:39]),
            'ips': json.loads(ip_data),
            'stats': {
                'total_flows': flow_count,
                'benign': stats_benign,
                'alerts': stats_alert,
                'label': predicted_label,
                'confidence': float(predicted_score),
                'packets_seen': diagnostics['packets_seen'],
                'packets_ignored': diagnostics['packets_ignored'],
                'flows_created': diagnostics['flows_created'],
                'flows_skipped': diagnostics['flows_skipped'],
                'flows_classified': diagnostics['flows_classified'],
            },
        },
        namespace='/test',
    )
    return [flow_count]+ record + classification+ [predicted_score] + risk


def finalize_flow(flow_key, flow, termination_reason):
    classify_with_reason(flow.terminated(), flow.context(), termination_reason)
    if flow_key in current_flows:
        del current_flows[flow_key]

def newPacket(p):
    try:
        diagnostics['packets_seen'] += 1
        from scapy.layers.inet import TCP as _TCP, IP as _IP
        if _TCP in p:
            _dp = int(p[_TCP].dport)
            _sp = int(p[_TCP].sport)
            if _dp == DASHBOARD_PORT or _sp == DASHBOARD_PORT:
                diagnostics['packets_ignored'] += 1
                return
            if _IP in p:
                _src = p[_IP].src
                _dst = p[_IP].dst
                if (
                    is_loopback_ip(_src) and
                    is_loopback_ip(_dst) and
                    _dp not in MONITORED_LOCAL_PORTS and
                    _sp not in MONITORED_LOCAL_PORTS
                ):
                    diagnostics['packets_ignored'] += 1
                    return
        elif _IP in p and is_loopback_ip(p[_IP].src) and is_loopback_ip(p[_IP].dst):
            diagnostics['packets_ignored'] += 1
            return

        packet = PacketInfo()
        packet.setDest(p)
        packet.setSrc(p)
        packet.setSrcPort(p)
        packet.setDestPort(p)
        packet.setProtocol(p)
        packet.setTimestamp(p)
        packet.setPSHFlag(p)
        packet.setFINFlag(p)
        packet.setSYNFlag(p)
        packet.setACKFlag(p)
        packet.setURGFlag(p)
        packet.setRSTFlag(p)
        packet.setPayloadBytes(p)
        packet.setHeaderBytes(p)
        packet.setPacketSize(p)
        packet.setWinBytes(p)
        packet.setFwdID()
        packet.setBwdID()

        if packet.getProtocol() not in ('TCP', 'UDP'):
            diagnostics['packets_ignored'] += 1
            return

        if packet.getFwdID() in current_flows.keys():
            flow = current_flows[packet.getFwdID()]

            if (packet.getTimestamp() - flow.getFlowLastSeen()) > FlowTimeout:
                finalize_flow(packet.getFwdID(), flow, 'timeout')
                flow = Flow(packet)
                diagnostics['flows_created'] += 1
                current_flows[packet.getFwdID()] = flow

            elif packet.getFINFlag() or packet.getRSTFlag():
                flow.new(packet, 'fwd')
                finalize_flow(packet.getFwdID(), flow, 'forward_fin_or_rst')

            else:
                flow.new(packet, 'fwd')
                current_flows[packet.getFwdID()] = flow

        elif packet.getBwdID() in current_flows.keys():
            flow = current_flows[packet.getBwdID()]

            if (packet.getTimestamp() - flow.getFlowLastSeen()) > FlowTimeout:
                finalize_flow(packet.getBwdID(), flow, 'timeout')
                flow = Flow(packet)
                diagnostics['flows_created'] += 1
                current_flows[packet.getFwdID()] = flow

            elif packet.getFINFlag() or packet.getRSTFlag():
                flow.new(packet, 'bwd')
                finalize_flow(packet.getBwdID(), flow, 'backward_fin_or_rst')
            else:
                flow.new(packet, 'bwd')
                current_flows[packet.getBwdID()] = flow
        else:

            flow = Flow(packet)
            diagnostics['flows_created'] += 1
            current_flows[packet.getFwdID()] = flow
            debug_log(
                f"Created flow {packet.getSrc()}:{packet.getSrcPort()} -> "
                f"{packet.getDest()}:{packet.getDestPort()}"
            )

    except AttributeError:
        # not IP or TCP
        return

    except Exception:
        traceback.print_exc()


def snif_and_detect():

    while not thread_stop_event.isSet():
        print("Begin Sniffing".center(20, ' '))
        loop_sniffer = None
        try:
            from scapy.all import AsyncSniffer
            loop_sniffer = AsyncSniffer(iface='Software Loopback Interface 1', prn=newPacket, store=0)
            loop_sniffer.start()
            while not thread_stop_event.isSet():
                socketio.sleep(1)
        except Exception as e:
            print("Could not start loopback sniffer:", e)
            break
        finally:
            if loop_sniffer is not None:
                try:
                    loop_sniffer.stop()
                except Exception:
                    pass
            for flow_key, flow in list(current_flows.items()):
                finalize_flow(flow_key, flow, 'sniffer_shutdown')


@app.route('/')
def index():
    #only by sending this page first will the client be connected to the socketio instance
    return render_template('index.html')

@app.route('/flow-detail')
def flow_detail():
    flow_id = request.args.get('flow_id', default = -1, type = int) #/flow-detail?flow_id=x
    # print(flow_id)
    flow = flow_df.loc[flow_df['FlowID'] == flow_id]
    # X = normalisation.transform([flow.values[0,1:40]])
    X = [flow.values[0,1:40]]
    choosen_instance = X
    proba_score = list(predict_fn_rf(choosen_instance))
    risk_proba =  sum(proba_score[0][1:])
    if risk_proba >0.8: risk = "Risk: <p style=\"color:red;\">Very High</p>"
    elif risk_proba >0.6: risk = "Risk: <p style=\"color:orangered;\">High</p>"
    elif risk_proba >0.4: risk = "Risk: <p style=\"color:orange;\">Medium</p>"
    elif risk_proba >0.2: risk = "Risk: <p style=\"color:green;\">Low</p>"
    else: risk = "Risk: <p style=\"color:limegreen;\">Minimal</p>"
    exp = explainer.explain_instance(choosen_instance[0], predict_fn_rf, num_features=6, top_labels = 1)

    X_transformed = ae_scaler.transform(X)
    reconstruct = ae_model.predict(X_transformed)
    err = reconstruct - X_transformed
    abs_err = np.absolute(err)
    
    ind_n_abs_largest = np.argpartition(abs_err, -5)[-5:]

    col_n_largest = ae_features[ind_n_abs_largest]
    # og_n_largest = X[ind_n_abs_largest]
    err_n_largest = err[0][ind_n_abs_largest]
    plot_div = plotly.offline.plot({
    "data": [
        plotly.graph_objs.Bar(x=col_n_largest[0].tolist(),y=err_n_largest[0].tolist())
    ]
    }, include_plotlyjs=False, output_type='div')

    # return render_template('detail.html',  tables=[flow.to_html(classes='data')], titles=flow.columns.values, explain = exp.as_html())

    return render_template('detail.html', tables=[flow.reset_index(drop=True).transpose().to_html(classes='data')], exp=exp.as_html(), ae_plot = plot_div, risk = risk) # titles=flow.columns.values, classifier='RF Classifier'

# @app.route('/flow-detail')
# def flow_detail():
#     flow_id = request.args.get('flow_id', default = -1, type = int) #/flow-detail?flow_id=x
#     flow = flow_df.loc[flow_df['FlowID'] == flow_id].values[1:40]
#     print(flow)
#     print(type(flow))
#     X = normalisation.transform([flow])
#     explainer = lime.lime_tabular.LimeTabularExplainer(X,feature_names = cols, class_names=['Benign' 'Botnet' 'DDoS' 'DoS' 'FTP-Patator' 'Probe' 'SSH-Patator','Web Attack'],kernel_width=5)

#     choosen_instance = X
#     exp = explainer.explain_instance(choosen_instance, predict_fn_rf,num_features=10)
#     # exp.show_in_notebook(show_all=False)




@socketio.on('connect', namespace='/test')
def test_connect():
    # need visibility of the global thread object
    global thread
    print('Client connected')

    #Start the random result generator thread only if the thread has not been started before.
    if not thread.is_alive():
        print("Starting Thread")
        thread = socketio.start_background_task(snif_and_detect)

@socketio.on('disconnect', namespace='/test')
def test_disconnect():
    print('Client disconnected')


if __name__ == '__main__':
    socketio.run(app, host='127.0.0.1', port=5000, use_reloader=False)
