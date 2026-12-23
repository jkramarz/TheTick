// OSDP assessment page. Pure helpers (decodeCaps, buildCmdQuery, verdictRow)
// are unit-tested in test/osdp.test.cjs -- keep them DOM-free.

const CAP_NAMES = {
    1: "Contact status monitoring",
    2: "Output control",
    3: "Card data format",
    4: "Reader LED control",
    5: "Reader audible output",
    6: "Reader text output",
    7: "Time keeping",
    8: "Check character support (1=CRC)",
    9: "Communication security (1=AES-128)",
    10: "Receive buffer size",
    11: "Largest combined message",
    12: "Smart card support",
    13: "Readers",
    14: "Biometrics",
    15: "Secure PIN entry",
    16: "OSDP version (1=60839-11-5, 2=2.2)",
};

function capName(fc) {
    return CAP_NAMES[fc] || ("Function " + fc);
}

function decodeCaps(caps) {
    return (caps || []).map(function (c) {
        let detail = "level=" + c.level + ", num=" + c.num;
        if (c.fc === 10) detail = "bytes=" + (c.level | (c.num << 8));
        return { fc: c.fc, name: capName(c.fc), detail: detail };
    });
}

function verdictRow(v) {
    const cls = { FAIL: "text-danger", WARN: "text-warning", PASS: "text-success", INFO: "text-info" }[v.level] || "";
    return '<tr><td class="' + cls + '"><b>' + v.level + '</b></td><td>' +
        v.check + '</td><td>' + v.detail + '</td></tr>';
}

function intField(id, dflt) {
    const el = $(id)[0];
    const n = el ? parseInt(el.value, 10) : NaN;
    return isNaN(n) ? dflt : n;
}

function checked(id) {
    const el = $(id)[0];
    return !!(el && el.checked);
}

function send_osdp_cmd(event, t) {
    event.preventDefault();
    let params = { t: t };
    if (t === "led") {
        params.reader = intField("#led_reader", 0);
        params.led = intField("#led_no", 0);
        params.on = intField("#led_on", 2);
        params.off = intField("#led_off", 0);
        params.timer = intField("#led_timer", 10);
    } else if (t === "buzzer") {
        params.reader = intField("#buz_reader", 0);
        params.ctrl = intField("#buz_ctrl", 2);
        params.on = intField("#buz_on", 1);
        params.off = intField("#buz_off", 0);
        params.rep = intField("#buz_rep", 1);
    } else if (t === "text") {
        params.reader = intField("#txt_reader", 0);
        params.ctrl = intField("#txt_ctrl", 3);
        params.temp = intField("#txt_temp", 5);
        params.row = 1; params.col = 1;
        params.text = $("#txt_text")[0] ? $("#txt_text")[0].value : "";
    } else if (t === "output") {
        params.no = intField("#out_no", 0);
        params.ctrl = intField("#out_ctrl", 0);
        params.timer = intField("#out_timer", 0);
    } else if (t === "status") {
        params.type = intField("#status_type", 0);
    } else if (t === "mfg") {
        params.vendor = intField("#mfg_vendor", 0);
        params.cmd = intField("#mfg_cmd", 0);
        params.data = $("#mfg_data")[0] ? $("#mfg_data")[0].value : "";
    } else if (t === "comset") {
        if (!checked("#comset_confirm")) { alert("Confirm the COMSET change first"); return false; }
        params.addr = intField("#comset_addr", 101);
        params.baud = intField("#comset_baud", 115200);
        params.confirm = 1;
    } else if (t === "keyset") {
        if (!checked("#keyset_confirm")) { alert("Confirm the KEYSET change first"); return false; }
        params.key = $("#keyset_key")[0] ? $("#keyset_key")[0].value : "";
        params.keytype = intField("#keyset_type", 1);
        params.confirm = 1;
    } else if (t === "keypress") {
        params.digits = $("#pin_digits")[0] ? $("#pin_digits")[0].value : "";
    }
    $.post("/osdp/cmd", params, function (data) {
        alert("OSDP cmd submitted: " + JSON.stringify(data));
        refresh_osdp_status();
    });
    return false;
}

function run_osdp_assessment() {
    $.get("/osdp/run", function (data) {
        $("#osdp_run_state").html(data.started ? "running…" : "not started (CP mode only?)");
        if (data.started) setTimeout(refresh_osdp_status, 16000);
    });
}

function reset_osdp_stats() {
    $.get("/osdp/resetstats", function () { refresh_osdp_status(); });
}

function buildScanQuery() {
    const bauds = ($("#scan_bauds")[0] ? $("#scan_bauds")[0].value : "").trim();
    return {
        bauds: bauds.length ? bauds : "9600,19200,38400,57600,115200",
        addr_min: intField("#scan_addr_min", 1),
        addr_max: intField("#scan_addr_max", 126),
    };
}

function scanRow(r) {
    const state = r.online ? '<span class="text-success">online</span>'
                           : '<span class="text-secondary">no reply</span>';
    const fmt = (v) => (v === undefined || v === null || v === 0) ? "-" : v;
    return "<tr><td>" + state + "</td><td>" + r.addr + "</td><td>" + r.baud + "</td><td>" +
        fmt(r.vendor_code) + "</td><td>" + fmt(r.model) + "</td><td>" + fmt(r.serial_number) +
        "</td><td>" + fmt(r.firmware_version) + "</td><td>" + fmt(r.sc_level) + "</td><td>" +
        fmt(r.crc_level) + "</td><td>" + fmt(r.readers) + "</td></tr>";
}

function renderScan(data) {
    const s = data || {};
    if (s.running) {
        $("#scan_state").html("scanning… baud=" + s.current_baud + ", addr=" + s.current_addr +
            ", probed=" + s.probed + ", found=" + s.found);
        setTimeout(refresh_osdp_scan, 1500);
    } else {
        $("#scan_state").html((s.stopped ? "stopped" : "idle") +
            " — probed=" + (s.probed || 0) + ", found=" + (s.found || 0));
    }
    $("#scanTable tbody").html((s.results || []).map(scanRow).join(""));
}

function start_osdp_scan(event) {
    event.preventDefault();
    $.post("/osdp/scan", buildScanQuery(), function (data) {
        $("#scan_state").html(data.started ? "scan started"
                                           : "not started (CP mode only, or busy)");
        if (data.started) setTimeout(refresh_osdp_scan, 1000);
    });
    return false;
}

function stop_osdp_scan() {
    $.post("/osdp/scan", { stop: 1 }, function () { refresh_osdp_scan(); });
}

function refresh_osdp_scan() {
    $.getJSON("/osdp/scan", renderScan);
}

function start_osdp_capture() {
    $.post("/osdp/capture", { start: 1, kb: intField("#capture_kb", 32) },
           function () { refresh_capture_status(); });
}

function stop_osdp_capture() {
    $.post("/osdp/capture", { stop: 1 }, function () { refresh_capture_status(); });
}

function clear_osdp_capture() {
    $.post("/osdp/capture", { clear: 1 }, function () { refresh_capture_status(); });
}

function refresh_capture_status() {
    $.getJSON("/osdp/status", function (data) {
        const s = (data && data.status) || {};
        let state = "idle";
        if (s.capture_recording) state = "recording";
        else if (s.capture_has_data) state = "stopped";
        $("#capture_state").html(state + " — frames=" + (s.capture_frames || 0) +
            ", dropped=" + (s.capture_dropped || 0) + ", bytes=" + (s.capture_bytes || 0));
        if (s.capture_recording) setTimeout(refresh_capture_status, 2000);
    });
}

function refresh_osdp_status() {
    $.getJSON("/osdp/status", function (data) {
        const s = data.status || {};
        let head = "mode=" + s.mode + ", security=" + s.security +
            ", addr=" + s.address + ", baud=" + s.baudrate;
        if (s.online !== undefined) {
            head += ", online=" + s.online + ", SC=" + s.sc_active + ", SCBK-D=" + s.scbkd_used;
        }
        head += "<br>tap: tx=" + s.tap_frames_tx + " rx=" + s.tap_frames_rx +
            ", plaintext tx/rx=" + s.tap_plaintext_tx + "/" + s.tap_plaintext_rx +
            ", bad-check rx=" + s.tap_bad_check_rx +
            ", peer CHLNG=" + s.tap_peer_chlng +
            ", peer SCBK-D=" + s.tap_scbkd_signal_rx +
            ", peer KEYSET=" + s.tap_peer_keyset;
        $("#osdp_status").html(head);

        $("#verdictTable tbody").html((data.verdicts || []).map(verdictRow).join(""));

        if (s.pd_id) {
            $("#osdp_pd_id").html(
                "vendor_code=" + s.pd_id.vendor_code + " model=" + s.pd_id.model +
                " serial=" + s.pd_id.serial_number + " firmware=" + s.pd_id.firmware_version +
                " version=" + s.pd_id.version);
        }
        if (s.caps) {
            let rows = "";
            decodeCaps(s.caps).forEach(function (c) {
                rows += "<tr><td>" + c.name + " (" + c.fc + ")</td><td>" + c.detail + "</td><td></td></tr>";
            });
            $("#capsTable tbody").html(rows);
        }
    });
}

$(document).ready(function () {
    if ($("#osdp_status")[0]) refresh_osdp_status();
    if ($("#scanTable")[0]) refresh_osdp_scan();
    if ($("#capture_state")[0]) refresh_capture_status();
});
