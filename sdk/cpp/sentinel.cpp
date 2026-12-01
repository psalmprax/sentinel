#include <iostream>
#include <stdexcept>
#include <string>
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <ctime>
#include <curl/curl.h>
#include <nlohmann/json.hpp>

using json = nlohmann::json;

class SentinelClient {
private:
    std::string api_key;
    std::string base_url;

    static size_t WriteCallback(void* contents, size_t size, size_t nmemb, void* userp) {
        ((std::string*)userp)->append((char*)contents, size * nmemb);
        return size * nmemb;
    }

public:
    SentinelClient(std::string key, std::string url) : api_key(key), base_url(url) {}

    // POST /v1/score. Send only the fields you have: unset ones take the API's defaults (e.g. currency).
    // Every call throws std::runtime_error on a network failure or a non-2xx response.
    json score_transaction(const json& txn) { return request("POST", "/v1/score", &txn); }

    // Risk-based authentication before a login or a sensitive action (login, add_beneficiary, change_phone,
    // change_email, reset_credentials, enrol_device, high_value_payment): "decision" is ALLOW, STEP_UP or
    // DENY, with the "step_up_methods" still safe and the "reasons". fields: device_id, ip_address,
    // session_id, phone (E.164).
    json authorize(const std::string& account_id, const std::string& action = "login",
                   json fields = json::object()) {
        fields["account_id"] = account_id;
        fields["action"] = action;
        return request("POST", "/v1/authorize", &fields);
    }

    // Account-takeover risk of a session; also where login outcomes are reported
    // (event: login_success, login_failure, step_up_passed...).
    json session_check(const std::string& account_id, const std::string& event = "session_check",
                       json fields = json::object()) {
        fields["account_id"] = account_id;
        fields["event"] = event;
        return request("POST", "/v1/auth/session-check", &fields);
    }

    // Insider risk (admin keys). Staff audit events: staff_id, event_type, occurred_at, account_id,
    // record_count; up to 5,000 per call.
    json report_staff_activity(const json& events) {
        json body = {{"events", events}};
        return request("POST", "/v1/staff-activity", &body);
    }
    json insider_score(const std::string& staff_id, int days = 30) {
        return request("GET", "/v1/insider-score/" + escape(staff_id) + "?days=" + std::to_string(days), nullptr);
    }
    json insider_leads(int days = 30) {
        return request("GET", "/v1/insider-leads?days=" + std::to_string(days), nullptr);
    }
    // Opens an investigation case from a staff member's findings, or returns the one already open.
    json open_insider_case(const std::string& staff_id, int days = 30) {
        json body = json::object();
        return request("POST", "/v1/insider-score/" + escape(staff_id) + "/case?days=" + std::to_string(days), &body);
    }

    // Score an international wire (receiver_country, amount, currency...).
    json score_cross_border(const json& payment) { return request("POST", "/v1/cross-border/score", &payment); }

private:
    static std::string escape(const std::string& segment) {
        static const char* hex = "0123456789ABCDEF";
        std::string out;
        for (unsigned char c : segment) {
            if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
                out += static_cast<char>(c);
            } else {
                out += '%';
                out += hex[c >> 4];
                out += hex[c & 15];
            }
        }
        return out;
    }

    json request(const std::string& method, const std::string& path, const json* body) {
        CURL* curl = curl_easy_init();
        if (!curl) {
            throw std::runtime_error("Sentinel: could not initialise libcurl");
        }
        std::string readBuffer;
        std::string full_url = base_url + path;
        struct curl_slist* headers = nullptr;
        headers = curl_slist_append(headers, "Content-Type: application/json");
        std::string auth_header = "X-Sentinel-Key: " + api_key;
        headers = curl_slist_append(headers, auth_header.c_str());
        std::string json_str = body ? body->dump() : "";

        curl_easy_setopt(curl, CURLOPT_URL, full_url.c_str());
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        if (method == "POST") {
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_str.c_str());
        }
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &readBuffer);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 10L);

        CURLcode res = curl_easy_perform(curl);
        long status = 0;
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
        curl_slist_free_all(headers);
        curl_easy_cleanup(curl);

        if (res != CURLE_OK) {
            throw std::runtime_error(std::string("Sentinel: request failed: ") + curl_easy_strerror(res));
        }
        if (status < 200 || status >= 300) {
            throw std::runtime_error("Sentinel API error " + std::to_string(status) + ": " + readBuffer);
        }
        return json::parse(readBuffer);
    }
};

int main() {
    const char* api_key = std::getenv("SENTINEL_API_KEY");
    // SENTINEL_URL like every other SDK; SENTINEL_BASE_URL is the earlier name, still read
    const char* base_url = std::getenv("SENTINEL_URL") ? std::getenv("SENTINEL_URL") : std::getenv("SENTINEL_BASE_URL");
    if (!api_key || !base_url) {
        std::cerr << "SENTINEL_API_KEY and SENTINEL_URL must be set" << std::endl;
        return 1;
    }
    SentinelClient client(api_key, base_url);

    json txn = {
        {"transaction_id", "SDK-CPP-" + std::to_string(std::time(nullptr)) + "-" + std::to_string(std::rand())},
        {"sender_id", "SDK-CPP-SENDER"},
        {"receiver_id", "SDK-PAYEE"},
        {"amount", 500000.0},
        {"timestamp", "2026-11-23T12:00:00Z"},
        {"channel", "MOBILE"},
        {"description", "guaranteed return crypto investment"},
        {"receiver_name", "Global Profit Ltd"},
        {"payee_name_verdict", "NO_MATCH"},
        {"receiver_bank_code", "GTBINGLA"},
        {"initiation", "push"}
    };

    std::cout << "--- Scoring Transaction via C++ SDK ---" << std::endl;
    try {
        json assessment = client.score_transaction(txn);
        bool mismatch = false;
        for (const auto& c : assessment.value("reason_codes", json::array())) {
            mismatch = mismatch || c.value("code", "") == "PAYEE_NAME_MISMATCH";
        }
        auto typologies = assessment.value("typologies", json::array());
        if (!(assessment.value("risk_score", 0.0) > 0) || !mismatch || typologies.empty()) {
            std::cerr << "C++ SDK check failed: " << assessment.dump() << std::endl;
            return 1;
        }
        std::string tag = std::to_string(std::time(nullptr)) + "-" + std::to_string(std::rand());
        std::string account = "SDK-CPP-ACC-" + tag;
        client.session_check(account, "login_success", {{"device_id", "PHONE-1"}, {"ip_address", "102.89.10.20"}});
        json auth = client.authorize(account, "change_phone", {{"device_id", "NEW-PHONE"}});
        auto fail = [](const std::string& what) { std::cerr << "C++ SDK check failed: " << what << std::endl; return 1; };
        if (auth.value("decision", "") != "STEP_UP") return fail("authorize");
        std::string staff = "SDK-CPP-STAFF-" + tag;
        char now[32];
        std::time_t t = std::time(nullptr);
        std::strftime(now, sizeof now, "%Y-%m-%dT%H:%M:%SZ", std::gmtime(&t));
        json sent = client.report_staff_activity(json::array({{{"staff_id", staff}, {"event_type", "export"},
                                                               {"record_count", 9000}, {"occurred_at", now}}}));
        if (sent.value("accepted", 0) != 1) return fail("staff activity");
        json alerts = client.insider_score(staff)["alerts"];
        if (std::find(alerts.begin(), alerts.end(), "BULK_EXPORT") == alerts.end()) return fail("insider score");
        bool listed = false;
        json leads = client.insider_leads();   // a named value: ranging over a temporary's member would dangle
        for (const auto& lead : leads["leads"]) listed = listed || lead.value("staff_id", "") == staff;
        if (!listed) return fail("insider leads");
        json first = client.open_insider_case(staff);
        if (client.open_insider_case(staff)["case_id"] != first["case_id"]) return fail("insider case");
        json flags = client.score_cross_border({{"receiver_country", "KP"}, {"amount", 10000}, {"currency", "USD"}})["flags"];
        if (std::find(flags.begin(), flags.end(), "CALL_FOR_ACTION_JURISDICTION") == flags.end()) return fail("cross-border");
        std::cout << "C++ SDK OK " << assessment.value("recommended_action", "") << " "
                  << typologies[0].value("code", "") << " " << auth.value("decision", "") << std::endl;
    } catch (const std::exception& e) {
        std::cerr << e.what() << std::endl;
        return 1;
    }

    return 0;
}
