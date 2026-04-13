$(document).ready(function () {
  var root = document.documentElement;
  var KEY = 'rtids-theme';

  function getTheme() {
    return root.getAttribute('data-theme') === 'dark' ? 'dark' : 'light';
  }

  function setTheme(mode) {
    root.setAttribute('data-theme', mode);
    localStorage.setItem(KEY, mode);
    $('#theme-toggle').text(mode === 'dark' ? 'Light mode' : 'Dark mode');
    applyChartTheme();
  }

  if (!localStorage.getItem(KEY)) {
    if (window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches) {
      setTheme('dark');
    }
  } else {
    $('#theme-toggle').text(getTheme() === 'dark' ? 'Light mode' : 'Dark mode');
  }

  $('#theme-toggle').on('click', function () {
    setTheme(getTheme() === 'dark' ? 'light' : 'dark');
  });

  var muted = function () {
    return getTheme() === 'dark' ? '#9aa5b1' : '#5c6570';
  };
  var grid = function () {
    return getTheme() === 'dark' ? '#2f3a48' : '#d8dee6';
  };

  var ctx = document.getElementById('myChart');
  var myChart = new Chart(ctx.getContext('2d'), {
    type: 'bar',
    data: {
      labels: [],
      datasets: [
        {
          data: [],
          backgroundColor: 'rgba(37, 99, 235, 0.75)',
          borderColor: 'rgba(37, 99, 235, 1)',
          borderWidth: 1,
        },
      ],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      legend: { display: false },
      scales: {
        xAxes: [
          {
            ticks: { fontColor: muted, maxRotation: 45, minRotation: 0 },
            gridLines: { color: grid },
          },
        ],
        yAxes: [
          {
            ticks: { beginAtZero: true, fontColor: muted },
            gridLines: { color: grid },
          },
        ],
      },
    },
  });

  function applyChartTheme() {
    var bar =
      getTheme() === 'dark' ? 'rgba(96, 165, 250, 0.85)' : 'rgba(37, 99, 235, 0.75)';
    var border = getTheme() === 'dark' ? 'rgba(96, 165, 250, 1)' : 'rgba(37, 99, 235, 1)';
    if (myChart.data.datasets[0]) {
      myChart.data.datasets[0].backgroundColor = bar;
      myChart.data.datasets[0].borderColor = border;
    }
    if (Chart.defaults.global) {
      Chart.defaults.global.defaultFontColor = muted();
    }
    myChart.update();
  }

  applyChartTheme();

  var socket = io('/test', { transports: ['polling', 'websocket'] });
  var messages_received = [];
  
  // Live Matrix Tracker
  var live_cm = { tp: 0, fp: 0, tn: 0, fn: 0 };

  // 39 feature names used in the model
  var FEATURE_NAMES = [
    "Flow Duration", "Bwd Packet Length Max", "Bwd Packet Length Min", "Bwd Packet Length Mean",
    "Bwd Packet Length Std", "Flow IAT Mean", "Flow IAT Std", "Flow IAT Max", "Flow IAT Min",
    "Fwd IAT Total", "Fwd IAT Mean", "Fwd IAT Std", "Fwd IAT Max", "Fwd IAT Min",
    "Bwd IAT Total", "Bwd IAT Mean", "Bwd IAT Std", "Bwd IAT Max", "Bwd IAT Min",
    "Fwd PSH Flags", "Fwd Packets/s", "Max Packet Length", "Packet Length Mean",
    "Packet Length Std", "Packet Length Variance", "FIN Flag Count", "SYN Flag Count",
    "PSH Flag Count", "ACK Flag Count", "URG Flag Count", "Average Packet Size",
    "Avg Bwd Segment Size", "Init_Win_bytes_forward", "Init_Win_bytes_backward",
    "Active Min", "Idle Mean", "Idle Std", "Idle Max", "Idle Min"
  ];

  socket.on('newresult', function (msg) {
    if (messages_received.length >= 12) {
      messages_received.shift();
    }
    // Store full message including features
    messages_received.push(msg);

    var html = '';
    for (var i = messages_received.length - 1; i >= 0; i--) {
      var m = messages_received[i];
      var row = m.result;
      var features = m.features || [];
      
      var isAttack = row[10] !== 'Benign';
      var rowClass = isAttack ? ' class="row-attack"' : '';
      
      html += '<tr' + rowClass + '>';
      // ID thru PID
      for (var j = 0; j <= 9; j++) {
        html += '<td>' + (row[j] !== undefined ? row[j].toString() : '') + '</td>';
      }
      
      // Prediction Badge
      var label = row[10] || 'Unknown';
      var badgeClass = isAttack ? 'badge-attack' : 'badge-benign';
      html += '<td><span class="badge ' + badgeClass + '">' + label + '</span></td>';
      
      // Prob & Risk
      var prob = row[11] || 0;
      var probPct = (parseFloat(prob) * 100).toFixed(1);
      var barClass = probPct > 80 ? 'bar-high' : (probPct > 50 ? 'bar-med' : 'bar-low');
      
      html += '<td>' + probPct + '% <div class="conf-bar-wrap"><div class="conf-bar-fill ' + barClass + '" style="width:' + probPct + '%"></div></div></td>';
      html += '<td>' + (row[12] || '') + '</td>';
      
      // Action button
      var featureJson = JSON.stringify(features).replace(/"/g, '&quot;');
      html += '<td><a href="#" class="view-details" data-id="' + row[0] + '" data-features="' + featureJson + '">Details</a></td>';
      html += '</tr>';
    }
    $('#details').html(html);

    if (msg.stats) {
      $('#metric-total').text(msg.stats.total_flows);
      $('#metric-benign').text(msg.stats.benign);
      $('#metric-alerts').text(msg.stats.alerts);
      $('#metric-conf').text(msg.stats.confidence.toFixed(2));
      $('#metric-label').text('Last: ' + msg.stats.label);
    }

    // Process Confusion Matrix updates for the *newest* message only
    // This assumes the latest message is visually index 0 in the reversed loop
    var latest = messages_received[messages_received.length - 1].result;
    var isPredAttack = latest[10] !== 'Benign';
    // Guesstimate Ground Truth: Traffic hitting port 9999 (our attack simulator) is an attack.
    var isTrueAttack = (String(latest[2]).indexOf('9999') !== -1 || String(latest[4]).indexOf('9999') !== -1);
    
    if (isTrueAttack && isPredAttack) {
        live_cm.tp++;
    } else if (!isTrueAttack && !isPredAttack) {
        live_cm.tn++;
    } else if (!isTrueAttack && isPredAttack) {
        live_cm.fp++;
    } else if (isTrueAttack && !isPredAttack) {
        live_cm.fn++;
    }
    
    $('#cm-tp').text(live_cm.tp);
    $('#cm-tn').text(live_cm.tn);
    $('#cm-fp').text(live_cm.fp);
    $('#cm-fn').text(live_cm.fn);
    
    var total = live_cm.tp + live_cm.tn + live_cm.fp + live_cm.fn;
    var acc = total > 0 ? (live_cm.tp + live_cm.tn) / total : 0;
    var prec = (live_cm.tp + live_cm.fp) > 0 ? live_cm.tp / (live_cm.tp + live_cm.fp) : 0;
    var rec = (live_cm.tp + live_cm.fn) > 0 ? live_cm.tp / (live_cm.tp + live_cm.fn) : 0;
    
    $('#metric-acc').text(total > 0 ? (acc * 100).toFixed(1) + '%' : '-');
    $('#metric-prec').text((live_cm.tp + live_cm.fp) > 0 ? (prec * 100).toFixed(1) + '%' : '-');
    $('#metric-rec').text((live_cm.tp + live_cm.fn) > 0 ? (rec * 100).toFixed(1) + '%' : '-');

    if (msg.ips && msg.ips.length) {
      for (var k = 0; k < msg.ips.length; k++) {
        myChart.data.datasets[0].data[k] = msg.ips[k].count;
        myChart.data.labels[k] = msg.ips[k].SourceIP;
      }
      myChart.update();
    }
  });

  // Flow Details Modal Logic
  $(document).on('click', '.view-details', function(e) {
    e.preventDefault();
    var flowId = $(this).data('id');
    var features = $(this).data('features');
    
    $('#modal-flow-id').text('Flow Details: #' + flowId);
    
    var tbody = '';
    if (features && features.length === 39) {
      for (var i = 0; i < FEATURE_NAMES.length; i += 2) {
        tbody += '<tr>';
        
        // Column 1
        var val1 = features[i] !== null && features[i] !== undefined ? features[i] : 'N/A';
        if (typeof val1 === 'number' && !Number.isInteger(val1)) val1 = val1.toFixed(4);
        tbody += '<td>' + FEATURE_NAMES[i] + '</td><td>' + val1 + '</td>';
        
        // Column 2
        if (i + 1 < FEATURE_NAMES.length) {
          var val2 = features[i + 1] !== null && features[i + 1] !== undefined ? features[i + 1] : 'N/A';
          if (typeof val2 === 'number' && !Number.isInteger(val2)) val2 = val2.toFixed(4);
          tbody += '<td>' + FEATURE_NAMES[i + 1] + '</td><td>' + val2 + '</td>';
        } else {
          tbody += '<td></td><td></td>';
        }
        
        tbody += '</tr>';
      }
    } else {
      tbody = '<tr><td colspan="4">Feature data unavailable for this flow.</td></tr>';
    }
    
    $('#modal-feature-table tbody').html(tbody);
    $('#flow-modal').fadeIn(150);
  });

  $('#modal-close').on('click', function() {
    $('#flow-modal').fadeOut(150);
  });

  $(window).on('click', function(e) {
    if ($(e.target).is('#flow-modal')) {
      $('#flow-modal').fadeOut(150);
    }
  });

  // Tab Logic
  $('.tab-button').on('click', function() {
    var tabId = $(this).data('tab');
    
    // Update active button
    $('.tab-button').removeClass('active');
    $(this).addClass('active');
    
    // Update active pane
    $('.tab-pane').removeClass('active');
    $('#' + tabId).addClass('active');
  });

});

