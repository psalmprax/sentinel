#include <iostream>
#include <string>
#include <cstdlib>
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

    json score_transaction(json txn) {
        CURL* curl;
        CURLcode res;
        std::string readBuffer;

        curl = curl_easy_init();
        if(curl) {
            std::string full_url = base_url + "/v1/score";
            struct curl_slist* headers = NULL;
            headers = curl_slist_append(headers, "Content-Type: application/json");
            std::string auth_header = "X-Sentinel-Key: " + api_key;
            headers = curl_slist_append(headers, auth_header.c_str());

            std::string json_str = txn.dump();

            curl_easy_setopt(curl, CURLOPT_URL, full_url.c_str());
            curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
            curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json_str.c_str());
            curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
            curl_easy_setopt(curl, CURLOPT_WRITEDATA, &readBuffer);

            res = curl_easy_perform(curl);
            curl_easy_cleanup(curl);

            return json::parse(readBuffer);
        }
        return json::object();
    }
};

int main() {
    const char* api_key = std::getenv("SENTINEL_API_KEY");
    const char* base_url = std::getenv("SENTINEL_BASE_URL");
    if (!api_key || !base_url) {
        std::cerr << "SENTINEL_API_KEY and SENTINEL_BASE_URL must be set" << std::endl;
        return 1;
    }
    SentinelClient client(api_key, base_url);

    json txn = {
        {"transaction_id", "TXN_CPP_88"},
        {"sender_id", "ATM_TERMINAL_01"},
        {"receiver_id", "ACC_MULE"},
        {"amount", 50000.0},
        {"timestamp", "2026-03-05T16:00:00Z"},
        {"channel", "ATM"}
    };

    std::cout << "--- Scoring Transaction via C++ SDK ---" << std::endl;
    json assessment = client.score_transaction(txn);
    std::cout << assessment.dump(4) << std::endl;

    return 0;
}
