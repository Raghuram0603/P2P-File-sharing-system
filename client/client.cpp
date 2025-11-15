#include <iostream>
#include <sstream>
#include <vector>
#include <string>
#include <cstring>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <pthread.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <algorithm>
#include <random>
#include <iomanip>
#include <openssl/evp.h>
#include <openssl/sha.h>
#include <set>
#include <chrono>
#include <thread>

using namespace std;

#define BUFFER_SIZE 524288
#define CHUNK_SIZE 524288 

string clientIP;
int clientPort;
int trackerSock;
pthread_mutex_t trackerSockMutex = PTHREAD_MUTEX_INITIALIZER;

struct ChunkInfo {
    int ind;
    string hash;
    vector<pair<string, int>> holders; 
};


struct downloads{
    string file;
    string fileStatus;
    string group;
};

vector<downloads> allDownloads;

struct FileInfo {
    string fname;
    string fpath;
    long long fsize;
    string sha1;
    vector<ChunkInfo> chunks;
};

string calcSHA1(const vector<char>& data) {
    unsigned char hash[SHA_DIGEST_LENGTH];
    SHA_CTX sha1;
    SHA1_Init(&sha1);
    SHA1_Update(&sha1, data.data(), data.size());
    SHA1_Final(hash, &sha1);
    
    stringstream ss;
    for(int i = 0; i < SHA_DIGEST_LENGTH; i++) {
        ss << hex << setw(2) << setfill('0') << (int)hash[i];
    }
    return ss.str();
}

bool sendCmd(const string& command) {
    pthread_mutex_lock(&trackerSockMutex);
    if (send(trackerSock, command.c_str(), command.length(), 0) < 0) {
        cout << "Failed to send command: " << strerror(errno) << endl;
        pthread_mutex_unlock(&trackerSockMutex);
        return false;
    }
    pthread_mutex_unlock(&trackerSockMutex);
    return true;
}

string receiveRes() {
    char buffer[BUFFER_SIZE] = {0};
    pthread_mutex_lock(&trackerSockMutex);
    int valread = read(trackerSock, buffer, BUFFER_SIZE);
    pthread_mutex_unlock(&trackerSockMutex);
    if (valread <= 0) {
        return "Failed to receive resp: " + string(strerror(errno));
    }
    return string(buffer);
}

void upload_file(const string& fpath, const string& grpid) {
    int fd = open(fpath.c_str(), O_RDONLY);
    if (fd == -1) {
        cout << "Unable to open file: " << fpath << " Error: " << strerror(errno) << endl;
        return;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        cout << "Unable to get file size: " << strerror(errno) << endl;
        close(fd);
        return;
    }
    long long fsize = st.st_size;

    vector<char> buffer(CHUNK_SIZE);
    SHA_CTX sha_ctx;
    SHA1_Init(&sha_ctx);

    vector<string> chunk_hashes;
    ssize_t bytes_read;
    while ((bytes_read = read(fd, buffer.data(), CHUNK_SIZE)) > 0) {
        SHA1_Update(&sha_ctx, buffer.data(), bytes_read);
        
        string chunkhash = calcSHA1(vector<char>(buffer.begin(), buffer.begin() + bytes_read));
        chunk_hashes.push_back(chunkhash);
    }

    close(fd);

    unsigned char hash[SHA_DIGEST_LENGTH];
    SHA1_Final(hash, &sha_ctx);
    string filehash = calcSHA1(vector<char>(hash, hash + SHA_DIGEST_LENGTH));

    stringstream ss;
    ss << "upload_file " << fpath << " " << grpid << " " << fsize << " " << filehash;
    for (const auto& chunkhash : chunk_hashes) {
        ss << " " << chunkhash;
    }

    if (sendCmd(ss.str())) {
        string resp = receiveRes();
        cout << resp << endl;
    }
}

FileInfo parseFInfo(const string& resp) {
    FileInfo finfo;
    istringstream iss(resp);
    string token;
    iss >> token >> finfo.fname >> finfo.fsize >> finfo.sha1;
    
    string chunkinfo;
    while (getline(iss, chunkinfo, ';')) {
        istringstream chunk_iss(chunkinfo);
        ChunkInfo chunk;
        chunk_iss >> chunk.ind >> chunk.hash;
        string holder, ip;
        int port;
        while (chunk_iss >> holder >> ip >> port) {
            chunk.holders.push_back({ip, port});
        }
        finfo.chunks.push_back(chunk);
    }
    
    return finfo;
}

bool downloadChunk(const ChunkInfo& chunk, const string& fpath, long long fsize, int dest, const pair<string, int>& holder) {
    cout << "Attempting to download chunk " << chunk.ind << " from " << holder.first << ":" << holder.second << endl;

    int sock = 0;
    struct sockaddr_in serv_addr;
    if ((sock = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        cout << "Socket creation error for chunk " << chunk.ind << endl;
        return false;
    }
    
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(holder.second);
    if (inet_pton(AF_INET, holder.first.c_str(), &serv_addr.sin_addr) <= 0) {
        cout << "Invalid addr for chunk " << chunk.ind << endl;
        close(sock);
        return false;
    }
    
    if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
        cout << "Connection Failed for chunk " << chunk.ind << ": " << strerror(errno) << endl;
        close(sock);
        return false;
    }
    
    string request = "GET_CHUNK " + fpath + " " + to_string(chunk.ind);
    cout << "Sending request: " << request << endl;
    send(sock, request.c_str(), request.length(), 0);
    
    vector<char> chunk_data;
    char buffer[BUFFER_SIZE];
    int totalReceived = 0;
    int bytesReceived;

    while (totalReceived < CHUNK_SIZE) {
        bytesReceived = recv(sock, buffer, min(BUFFER_SIZE, CHUNK_SIZE - totalReceived), 0);
        if (bytesReceived > 0) {
            chunk_data.insert(chunk_data.end(), buffer, buffer + bytesReceived);
            totalReceived += bytesReceived;
        } else if (bytesReceived == 0) {
            cout << "Connection closed by peer. Received " << totalReceived << " bytes so far." << endl;
            break;
        } else {
            cout << "Error receiving data: " << strerror(errno) << endl;
            close(sock);
            return false;
        }
    }
    
    close(sock);
    
    cout << "Received " << chunk_data.size() << " bytes for chunk " << chunk.ind << endl;

    if (chunk_data.empty()) {
        cout << "No data received for chunk " << chunk.ind << endl;
        return false;
    }

    string chunk_sha1 = calcSHA1(chunk_data);
    cout << "Calculated hash: " << chunk_sha1 << endl;
    cout << "Expected hash:   " << chunk.hash << endl;
    
    if (chunk_sha1 != chunk.hash) {
        cout << "Chunk " << chunk.ind << " verification failed" << endl;
        return false;
    }
    
    off_t offset = (off_t)chunk.ind * CHUNK_SIZE;
    if (lseek(dest, offset, SEEK_SET) == -1) {
        cout << "Error seeking to position " << offset << " for chunk " << chunk.ind << ": " << strerror(errno) << endl;
        return false;
    }

    ssize_t written = write(dest, chunk_data.data(), chunk_data.size());
    if (written == -1) {
        cout << "Error writing chunk " << chunk.ind << ": " << strerror(errno) << endl;
        return false;
    } 
    else if (written != chunk_data.size()) {
        cout << "Incomplete write for chunk " << chunk.ind << ". Written " << written << " of " << chunk_data.size() << " bytes" << endl;
        return false;
    }        
    cout << "Chunk " << chunk.ind << " downloaded and verified successfully" << endl;
    return true;
}

void downloadFile(const FileInfo& finfo, const string& destpath, const string& group_id) {
    int fd = open(destpath.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd == -1) {
        cout << "Error creating file: " << destpath << " Error: " << strerror(errno) << endl;
        return;
    }
    
    vector<bool> downloaded_chunks(finfo.chunks.size(), false);

    set<pair<string, int>> unique_holders;
    for (const auto& chunk : finfo.chunks) {
        for (const auto& holder : chunk.holders) {
            unique_holders.insert(holder);
        }
    }
    
    vector<pair<string, int>> holders(unique_holders.begin(), unique_holders.end());
    
    bool all_chunks_downloaded = false;
    size_t current_holder = 0;
    int count=0;

    while (count<3) {
        all_chunks_downloaded = true;
        
        for (size_t i = 0; i < holders.size(); ++i) {
            bool chunk_downloaded = false;
            
            
            for (size_t j = 0; j < finfo.chunks.size(); ++j) {
                if (!downloaded_chunks[j] && 
                    find(finfo.chunks[j].holders.begin(), finfo.chunks[j].holders.end(), holders[current_holder]) != finfo.chunks[j].holders.end()) {
                    cout<<holders[current_holder].first<<" : "<<holders[current_holder].second<<"\n";
                    if (downloadChunk(finfo.chunks[j], finfo.fname, finfo.fsize, fd, holders[current_holder])) {
                        downloaded_chunks[j] = true;
                        chunk_downloaded = true;
                        current_holder = (current_holder + 1) % holders.size();
                        
                        stringstream ss;
                        ss << "update_chunks " << group_id << " " << finfo.fname << " " << j;
                        sendCmd(ss.str());
                        receiveRes();
                        
                        break;  // Move to next holder
                    }
                }
            }
            
            if (!chunk_downloaded) {
                cout << "No available chunk found for holder " << holders[current_holder].first << ":" << holders[current_holder].second << endl;
            }
            
            
        }
        
        for (bool chunk_status : downloaded_chunks) {
            if (!chunk_status) {
                all_chunks_downloaded = false;
                break;
            }
        }
        
        if (!all_chunks_downloaded) {
            cout << "Not all chunks downloaded. Starting another round..." << endl;
        }
        count++;
    }

    close(fd);

    fd = open(destpath.c_str(), O_RDONLY);
    if (fd == -1) {
        cout << "Error opening file for verification: " << strerror(errno) << endl;
        return;
    }

    SHA_CTX sha_ctx;
    SHA1_Init(&sha_ctx);
    vector<char> buffer(CHUNK_SIZE);
    ssize_t bytes_read;
    while ((bytes_read = read(fd, buffer.data(), CHUNK_SIZE)) > 0) {
        SHA1_Update(&sha_ctx, buffer.data(), bytes_read);
    }
    close(fd);

    unsigned char hash[SHA_DIGEST_LENGTH];
    SHA1_Final(hash, &sha_ctx);
    string filehash = calcSHA1(vector<char>(hash, hash + SHA_DIGEST_LENGTH));

    if (filehash == finfo.sha1) {
        cout << "File downloaded and verified successfully" << endl;
        downloads downloadInfo;
        downloadInfo.file=finfo.fname;
        downloadInfo.fileStatus="C";
        downloadInfo.group=group_id;
        allDownloads.push_back(downloadInfo);

    } else {
        cout << "File verification failed" << endl;
    }
}
void* handleClientRequests(void* arg) {
    int server_fd;
    struct sockaddr_in addr;
    int addrlen = sizeof(addr);
    
    if ((server_fd = socket(AF_INET, SOCK_STREAM, 0)) == 0) {
        perror("socket failed");
        exit(EXIT_FAILURE);
    }
    
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port = htons(clientPort);
    
    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind failed");
        exit(EXIT_FAILURE);
    }
    
    if (listen(server_fd, 3) < 0) {
        perror("listen");
        exit(EXIT_FAILURE);
    }
    
    cout << "Peer is listening on port " << clientPort << endl;

    while(true) {
        int new_socket;
        if ((new_socket = accept(server_fd, (struct sockaddr *)&addr, (socklen_t*)&addrlen)) < 0) {
            perror("accept");
            continue;
        }
        
        char buffer[BUFFER_SIZE] = {0};
        int valread = read(new_socket, buffer, BUFFER_SIZE);
        string request(buffer);
        
        cout << "Received request: " << request << endl;

        istringstream iss(request);
        string command, fname;
        int chunk_index;
        iss >> command >> fname >> chunk_index;
        
        if (command == "GET_CHUNK") {
            cout << "Received request for chunk " << chunk_index << " of file " << fname << endl;
            
            int fd = open(fname.c_str(), O_RDONLY);
            if (fd != -1) {

                off_t offset = (off_t)chunk_index * CHUNK_SIZE;
                if (lseek(fd, offset, SEEK_SET) != -1) {
                    vector<char> chunk_data(CHUNK_SIZE);
                    ssize_t bytes_read = read(fd, chunk_data.data(), CHUNK_SIZE);
                    if (bytes_read > 0) {
                        send(new_socket, chunk_data.data(), bytes_read, 0);
                        cout << "Sent " << bytes_read << " bytes for chunk " << chunk_index << endl;
                    } else {
                        cout << "Error reading chunk data: " << strerror(errno) << endl;
                    }
                } else {
                    cout << "Error seeking to chunk position: " << strerror(errno) << endl;
                }
                close(fd);
            } else {
                cout << "Error opening file: " << strerror(errno) << endl;
            }
        } else {
            cout << "Unknown command received: " << command << endl;
        }
        
        close(new_socket);
    }

    return NULL;
}

bool testConnection(const string& peerIP, int peerPort) {
    int sock = 0;
    struct sockaddr_in serv_addr;
    if ((sock = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        cout << "Socket creation error" << endl;
        return false;
    }
    
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(peerPort);
    if (inet_pton(AF_INET, peerIP.c_str(), &serv_addr.sin_addr) <= 0) {
        cout << "Invalid addr" << endl;
        close(sock);
        return false;
    }
    
    if (connect(sock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
        cout << "Connection Failed: " << strerror(errno) << endl;
        close(sock);
        return false;
    }

    cout << "Connected successfully to " << peerIP << ":" << peerPort << endl;

    string message = "TEST_CONNECTION";
    send(sock, message.c_str(), message.length(), 0);
    cout << "Sent message: " << message << endl;

    char buffer[BUFFER_SIZE] = {0};
    int valread = read(sock, buffer, BUFFER_SIZE);
    if (valread > 0) {
        cout << "Received: " << buffer << endl;
    } else {
        cout << "No resp received" << endl;
    }

    close(sock);
    return true;
}

void handleCmd(const string& input) {
    istringstream iss(input);
    string command;
    iss >> command;
    
    if (command == "upload_file") {
        string fpath, grpid;
        iss >> fpath >> grpid;
        upload_file(fpath, grpid);
    }
    else if (command == "download_file") {
        string grpid, fname, destination;
        iss >> grpid >> fname >> destination;
        string cmd = "download_file " + grpid + " " + fname;
        if (sendCmd(cmd)) {
            string resp = receiveRes();
            if (resp.substr(0, 9) == "FILE_INFO") {
                FileInfo finfo = parseFInfo(resp);
                cout<<finfo.fname<<"\n";
                cout<<finfo.fpath<<"\n";

                downloadFile(finfo, destination, grpid);
            } else {
                cout << resp << endl;
            }
        }
    }
    else if (command == "create_user") {
        string username, password;
        iss >> username >> password;
        string cmd = command + " " + username + " " + password + " " + clientIP + " " + to_string(clientPort);
        if (sendCmd(cmd)) {
            cout << receiveRes() << endl;
        }
    }
    else if (command == "login") {
        string username, password;
        iss >> username >> password;
        string cmd = command + " " + username + " " + password + " " + clientIP + " " + to_string(clientPort);
        if (sendCmd(cmd)) {
            cout << receiveRes() << endl;
        }
    }
    else if (command == "create_group" || command == "join_group" || command == "leave_group" ||
             command == "list_requests" || command == "accept_request" || command == "list_groups" || 
             command == "list_files" || command == "stop_share") {
        if (sendCmd(input)) {
            cout << receiveRes() << endl;
        }
    }
    else if(command == "show_downloads"){

        if(allDownloads.empty()){
            cout<<"No Downloads Yet!"<<endl;
        }

        for(auto fileInfo: allDownloads){
            cout<<"["<<fileInfo.fileStatus<<"]"<<" "<<fileInfo.group<<" "<<fileInfo.file<<endl;
        }

    }
    else if (command == "test_connection") {
        string peerIP;
        int peerPort;
        iss >> peerIP >> peerPort;
        if (testConnection(peerIP, peerPort)) {
            cout << "Connection test successful" << endl;
        } else {
            cout << "Connection test failed" << endl;
        }
    }
    else if (command == "exit") {
        cout << "Exiting...\n";
        close(trackerSock);
        exit(0);
    }
    else {
        cout << "Invalid command. Available commands are:\n";
        cout << "create_user <username> <password>\n";
        cout << "login <username> <password>\n";
        cout << "create_group <group_id>\n";
        cout << "join_group <group_id>\n";
        cout << "leave_group <group_id>\n";
        cout << "list_requests <group_id>\n";
        cout << "accept_request <group_id> <user_id>\n";
        cout << "list_groups\n";
        cout << "list_files <group_id>\n";
        cout << "upload_file <file_path> <group_id>\n";
        cout << "download_file <group_id> <file_name> <destpath>\n";
        cout << "stop_share <group_id> <file_name>\n";
        cout << "test_connection <peer_ip> <peer_port>\n";
        cout << "exit\n";
    }
}

int main(int argc, char* argv[]) {
    if (argc != 3) {
        cout << "Usage: " << argv[0] << " <IP>:<PORT> <tracker_info.txt>\n";
        return 1;
    }

    string clientAddr = argv[1];
    string trackerFile = argv[2];

    size_t colonPos = clientAddr.find(':');
    if (colonPos == string::npos) {
        cout << "Invalid client addr format. Use <IP>:<PORT>\n";
        return 1;
    }

    clientIP = clientAddr.substr(0, colonPos);
    clientPort = stoi(clientAddr.substr(colonPos + 1));

    int trackerInfoFd = open(trackerFile.c_str(), O_RDONLY);
    if (trackerInfoFd == -1) {
        cout << "Unable to open tracker info file: " << strerror(errno) << endl;
        return 1;
    }

    char buffer[BUFFER_SIZE];
    ssize_t bytesRead = read(trackerInfoFd, buffer, BUFFER_SIZE - 1);
    close(trackerInfoFd);

    if (bytesRead <= 0) {
        cout << "Error reading tracker info file: " << strerror(errno) << endl;
        return 1;
    }

    buffer[bytesRead] = '\0';
    string trackerInfo(buffer);
    istringstream iss(trackerInfo);
    string trackerIP;
    int trackerPort;
    if (!(iss >> trackerIP >> trackerPort)) {
        cout << "Invalid tracker info format.\n";
        return 1;
    }

    struct sockaddr_in serv_addr;
    if ((trackerSock = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
        cout << "Socket creation error: " << strerror(errno) << endl;
        return -1;
    }

    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(trackerPort);
    if (inet_pton(AF_INET, trackerIP.c_str(), &serv_addr.sin_addr) <= 0) {
        cout << "Invalid addr/ Address not supported\n";
        return -1;
    }

    if (connect(trackerSock, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
        cout << "Connection Failed: " << strerror(errno) << endl;
        return -1;
    }

    cout << "Connected to tracker.\n";


    pthread_t server_thread;
    if (pthread_create(&server_thread, NULL, handleClientRequests, NULL) != 0) {
        cerr << "Failed to create server thread: " << strerror(errno) << endl;
        return 1;
    }

    string input;
    while (true) {
        cout << "> ";
        getline(cin, input);
        handleCmd(input);
    }

    pthread_join(server_thread, NULL);
    pthread_detach(server_thread);
    return 0;
}
