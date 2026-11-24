#include <iostream>
#include <stdexcept>
#include <string>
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
    // Throws std::runtime_error on a network failure or a non-2xx response.
    json score_transaction(const json& txn) {
        CURL* curl = curl_easy_init();
        if (!curl) {
            throw std::runtime_error("Sentinel: could not initialise libcurl");
        }
        std::string readBuffer;
        std::string full_url = base_url + "/v1/score";
        struct curl_slist* headers = nullptr;
        headers = curl_slist_append(headers, "Content-Type: application/json");
        std::string auth_header = "X-Sentinel-Key: " + api_key;
        headers = curl_slist_append(headers, auth_header.c_str());
        std::string json_str = txn.dump();

        curl_easy_setopt(curl, CURLOPT_URL, full_url.c_str());
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_str.c_str());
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
        std::cout << "C++ SDK OK " << assessment.value("recommended_action", "") << " "
                  << typologies[0].value("code", "") << std::endl;
    } catch (const std::exception& e) {
        std::cerr << e.what() << std::endl;
        return 1;
    }

    return 0;
}
