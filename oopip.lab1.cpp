#include <algorithm>
#include <cctype>
#include <cstdio>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace autosalon {

namespace security {

enum class Role { Manager, Salesperson, Viewer };

inline std::string roleToString(Role role) {
    switch (role) {
    case Role::Manager:
        return "Manager";
    case Role::Salesperson:
        return "Salesperson";
    case Role::Viewer:
        return "Viewer";
    }
    return "Viewer";
}

inline Role roleFromString(const std::string &value) {
    static const std::unordered_map<std::string, Role> mapping = {
        {"manager", Role::Manager}, {"salesperson", Role::Salesperson}, {"viewer", Role::Viewer}};
    std::string lowered;
    lowered.reserve(value.size());
    for (char c : value) {
        lowered.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    auto it = mapping.find(lowered);
    return it != mapping.end() ? it->second : Role::Viewer;
}

class Crypto {
public:
    static std::string encrypt(const std::string &plain, const std::string &key) {
        if (key.empty()) {
            throw std::invalid_argument("encryption key must not be empty");
        }
        std::string mixed = applyXor(plain, key);
        return toHex(mixed);
    }

    static std::string decrypt(const std::string &cipher, const std::string &key) {
        if (cipher.empty()) {
            return {};
        }
        std::string decoded = fromHex(cipher);
        return applyXor(decoded, key);
    }

private:
    static std::string applyXor(const std::string &data, const std::string &key) {
        std::string output(data.size(), '\0');
        for (size_t i = 0; i < data.size(); ++i) {
            output[i] = static_cast<char>(data[i] ^ key[i % key.size()]);
        }
        return output;
    }

    static std::string toHex(const std::string &data) {
        static const char *hexDigits = "0123456789ABCDEF";
        std::string hex;
        hex.reserve(data.size() * 2);
        for (unsigned char byte : data) {
            hex.push_back(hexDigits[byte >> 4]);
            hex.push_back(hexDigits[byte & 0x0F]);
        }
        return hex;
    }

    static std::string fromHex(const std::string &hex) {
        auto hexToInt = [](char c) -> int {
            if (c >= '0' && c <= '9') {
                return c - '0';
            }
            if (c >= 'A' && c <= 'F') {
                return 10 + (c - 'A');
            }
            if (c >= 'a' && c <= 'f') {
                return 10 + (c - 'a');
            }
            throw std::runtime_error("invalid hex digit in encrypted data");
        };

        if (hex.size() % 2 != 0) {
            throw std::runtime_error("corrupted encrypted string");
        }
        std::string data(hex.size() / 2, '\0');
        for (size_t i = 0; i < data.size(); ++i) {
            int high = hexToInt(hex[2 * i]);
            int low = hexToInt(hex[2 * i + 1]);
            data[i] = static_cast<char>((high << 4) | low);
        }
        return data;
    }
};

class User {
public:
    User(std::string username, Role role) : username_(std::move(username)), role_(role) {}
    virtual ~User() = default;
    Role getRole() const { return role_; }
    const std::string &getUsername() const { return username_; }
    virtual std::string title() const = 0;

private:
    std::string username_;
    Role role_;
};

class Manager : public User {
public:
    explicit Manager(std::string username) : User(std::move(username), Role::Manager) {}
    std::string title() const override { return "Менеджер"; }
};

class Salesperson : public User {
public:
    explicit Salesperson(std::string username) : User(std::move(username), Role::Salesperson) {}
    std::string title() const override { return "Продавец-консультант"; }
};

class Viewer : public User {
public:
    explicit Viewer(std::string username) : User(std::move(username), Role::Viewer) {}
    std::string title() const override { return "Наблюдатель"; }
};

struct Credential {
    std::string username;
    std::string encryptedPassword;
    Role role;
};

class AuthService {
public:
    explicit AuthService(std::filesystem::path storagePath)
        : storagePath_(std::move(storagePath)) {}

    void load() {
        credentials_.clear();
        std::ifstream input(storagePath_);
        if (!input.is_open()) {
            return;
        }
        std::string line;
        while (std::getline(input, line)) {
            if (line.empty()) {
                continue;
            }
            std::stringstream ss(line);
            std::string username;
            std::string encrypted;
            std::string role;
            if (std::getline(ss, username, ';') && std::getline(ss, encrypted, ';') && std::getline(ss, role, ';')) {
                credentials_.push_back({username, encrypted, roleFromString(role)});
            }
        }
    }

    void save() const {
        std::ofstream output(storagePath_);
        if (!output.is_open()) {
            throw std::runtime_error("Не удалось сохранить пользователей в файл");
        }
        for (const auto &cred : credentials_) {
            output << cred.username << ';' << cred.encryptedPassword << ';' << roleToString(cred.role) << '\n';
        }
    }

    std::shared_ptr<User> authenticate(const std::string &username, const std::string &password) const {
        auto it = std::find_if(credentials_.begin(), credentials_.end(), [&](const Credential &cred) {
            return cred.username == username;
        });
        if (it == credentials_.end()) {
            return nullptr;
        }
        std::string decrypted = Crypto::decrypt(it->encryptedPassword, key_);
        if (decrypted != password) {
            return nullptr;
        }
        return instantiateUser(*it);
    }

    bool registerUser(const std::string &username, const std::string &password, Role role) {
        auto exists = std::any_of(credentials_.begin(), credentials_.end(), [&](const Credential &cred) {
            return cred.username == username;
        });
        if (exists) {
            return false;
        }
        Credential credential{username, Crypto::encrypt(password, key_), role};
        credentials_.push_back(credential);
        save();
        return true;
    }

    void ensureDefaultAdmin() {
        if (std::none_of(credentials_.begin(), credentials_.end(), [](const Credential &cred) {
                return cred.role == Role::Manager;
            })) {
            credentials_.push_back({"admin", Crypto::encrypt("admin", key_), Role::Manager});
            save();
        }
    }

private:
    std::shared_ptr<User> instantiateUser(const Credential &cred) const {
        switch (cred.role) {
        case Role::Manager:
            return std::make_shared<Manager>(cred.username);
        case Role::Salesperson:
            return std::make_shared<Salesperson>(cred.username);
        case Role::Viewer:
        default:
            return std::make_shared<Viewer>(cred.username);
        }
    }

    std::filesystem::path storagePath_;
    std::vector<Credential> credentials_;
    const std::string key_ = "AutoDealerKey";
};

} // namespace security

namespace model {

class Entity {
public:
    explicit Entity(int id = 0) : id_(id) {}
    virtual ~Entity() = default;
    int getId() const { return id_; }
    void setId(int id) { id_ = id; }

private:
    int id_;
};

class Printable {
public:
    virtual ~Printable() = default;
    virtual void print(std::ostream &os) const = 0;
};

class Vehicle : public Entity, public Printable {
public:
    Vehicle(int id, std::string brand, std::string model, int year)
        : Entity(id), brand_(std::move(brand)), model_(std::move(model)), year_(year) {
        if (year < 1900) {
            throw std::invalid_argument("Год выпуска должен быть не меньше 1900");
        }
    }

    const std::string &getBrand() const { return brand_; }
    const std::string &getModel() const { return model_; }
    int getYear() const { return year_; }
    void setYear(int year) {
        if (year < 1900) {
            throw std::invalid_argument("Год выпуска должен быть не меньше 1900");
        }
        year_ = year;
    }

    void print(std::ostream &os) const override {
        os << brand_ << ' ' << model_ << " (" << year_ << ")";
    }

    virtual double price() const = 0;
    virtual std::string category() const = 0;

protected:
    std::string brand_;
    std::string model_;
    int year_;
};

class Car : public Vehicle {
public:
    Car(int id, std::string brand, std::string model, int year, double basePrice, int stock, std::string transmission)
        : Vehicle(id, std::move(brand), std::move(model), year), basePrice_(basePrice), stock_(stock),
          transmission_(std::move(transmission)) {
        if (basePrice <= 0.0) {
            throw std::invalid_argument("Цена автомобиля должна быть положительной");
        }
        if (stock < 0) {
            throw std::invalid_argument("Количество автомобилей не может быть отрицательным");
        }
        ++produced_;
    }

    ~Car() override = default;

    double price() const override { return basePrice_ * (1.0 + luxuryTax_); }

    std::string category() const override { return "ДВС"; }

    int getStock() const { return stock_; }

    void setStock(int stock) {
        if (stock < 0) {
            throw std::invalid_argument("Количество автомобилей не может быть отрицательным");
        }
        stock_ = stock;
    }

    double getBasePrice() const { return basePrice_; }

    void setBasePrice(double price) {
        if (price <= 0.0) {
            throw std::invalid_argument("Цена должна быть положительной");
        }
        basePrice_ = price;
    }

    const std::string &getTransmission() const { return transmission_; }

    static void setLuxuryTax(double value) { luxuryTax_ = value; }

    static double getLuxuryTax() { return luxuryTax_; }

    static int getProducedCount() { return produced_; }

    bool operator<(const Car &other) const { return price() < other.price(); }

    bool operator==(const Car &other) const { return getId() == other.getId(); }

    friend std::ostream &operator<<(std::ostream &os, const Car &car) {
        os << "#" << car.getId() << ' ' << car.brand_ << ' ' << car.model_ << ", " << car.year_
           << ", коробка: " << car.transmission_ << ", базовая стоимость: " << car.basePrice_
           << ", с наценкой: " << car.price() << ", остаток: " << car.stock_;
        return os;
    }

    friend std::istream &operator>>(std::istream &is, Car &car) {
        double price;
        int stock;
        is >> price >> stock;
        if (is) {
            car.setBasePrice(price);
            car.setStock(stock);
        }
        return is;
    }

protected:
    double basePrice_;
    int stock_;
    std::string transmission_;
    static inline double luxuryTax_ = 0.05;
    static inline int produced_ = 0;
};

class ElectricCar : public Car {
public:
    ElectricCar(int id, std::string brand, std::string model, int year, double basePrice, int stock, double batteryCapacity)
        : Car(id, std::move(brand), std::move(model), year, basePrice, stock, "Одноступенчатая"),
          batteryCapacity_(batteryCapacity) {
        if (batteryCapacity <= 0.0) {
            throw std::invalid_argument("Емкость батареи должна быть положительной");
        }
    }

    double price() const override { return basePrice_ * 1.15 + batteryCapacity_ * 40.0; }

    std::string category() const override { return "Электро"; }

    double getBattery() const { return batteryCapacity_; }

private:
    double batteryCapacity_;
};

class Customer : public Entity, public Printable {
public:
    Customer(int id, std::string name, std::string phone, std::string email)
        : Entity(id), name_(std::move(name)), phone_(std::move(phone)), email_(std::move(email)) {}

    const std::string &getName() const { return name_; }
    const std::string &getPhone() const { return phone_; }
    void setPhone(const std::string &phone) { phone_ = phone; }
    const std::string &getEmail() const { return email_; }
    void setEmail(const std::string &email) { email_ = email; }

    void print(std::ostream &os) const override {
        os << "#" << getId() << ' ' << name_ << " | " << phone_ << " | " << email_;
    }

    friend std::ostream &operator<<(std::ostream &os, const Customer &customer) {
        customer.print(os);
        return os;
    }

private:
    std::string name_;
    std::string phone_;
    std::string email_;
};

class Order : public Entity, public Printable {
public:
    Order(int id, int carId, int customerId, int quantity, double unitPrice, std::time_t timestamp)
        : Entity(id), carId_(carId), customerId_(customerId), quantity_(quantity), unitPrice_(unitPrice),
          timestamp_(timestamp) {
        if (quantity <= 0) {
            throw std::invalid_argument("Количество должно быть положительным");
        }
    }

    double total() const { return unitPrice_ * quantity_; }

    double totalWithTax() const { return total() * (1.0 + taxRate_); }

    int carId() const { return carId_; }
    int customerId() const { return customerId_; }
    int quantity() const { return quantity_; }
    std::time_t timestamp() const { return timestamp_; }

    static void setTaxRate(double rate) { taxRate_ = rate; }

    static double getTaxRate() { return taxRate_; }

    bool operator<(const Order &other) const { return total() < other.total(); }

    void print(std::ostream &os) const override {
        std::tm *timeInfo = std::localtime(&timestamp_);
        char buffer[32];
        if (timeInfo != nullptr) {
            std::strftime(buffer, sizeof(buffer), "%d.%m.%Y %H:%M", timeInfo);
        } else {
            std::snprintf(buffer, sizeof(buffer), "%ld", static_cast<long>(timestamp_));
        }
        os << "Заказ #" << getId() << " | авто:" << carId_ << " | клиент:" << customerId_ << " | кол-во: "
           << quantity_ << " | сумма: " << total() << " | с налогом: " << totalWithTax() << " | дата: "
           << buffer;
    }

    friend std::ostream &operator<<(std::ostream &os, const Order &order) {
        order.print(os);
        return os;
    }

private:
    int carId_;
    int customerId_;
    int quantity_;
    double unitPrice_;
    std::time_t timestamp_;
    static inline double taxRate_ = 0.13;
};

} // namespace model

namespace storage {

template <typename T> class Repository {
public:
    using Ptr = std::shared_ptr<T>;

    Ptr add(const T &entity) {
        Ptr copy = std::make_shared<T>(entity);
        return store(copy);
    }

    Ptr store(const Ptr &entity) {
        if (entity->getId() == 0) {
            entity->setId(nextId_++);
        } else {
            nextId_ = std::max(nextId_, entity->getId() + 1);
        }
        data_.push_back(entity);
        return entity;
    }

    bool remove(int id) {
        auto it = std::find_if(data_.begin(), data_.end(), [&](const Ptr &ptr) { return ptr->getId() == id; });
        if (it == data_.end()) {
            return false;
        }
        data_.erase(it);
        return true;
    }

    Ptr find(int id) const {
        auto it = std::find_if(data_.begin(), data_.end(), [&](const Ptr &ptr) { return ptr->getId() == id; });
        return it != data_.end() ? *it : nullptr;
    }

    std::vector<Ptr> all() const { return data_; }

    template <typename Predicate> std::vector<Ptr> filter(Predicate predicate) const {
        std::vector<Ptr> result;
        for (const auto &item : data_) {
            if (predicate(*item)) {
                result.push_back(item);
            }
        }
        return result;
    }

    template <typename Comparator> std::vector<Ptr> sorted(Comparator comparator) const {
        std::vector<Ptr> copy = data_;
        std::sort(copy.begin(), copy.end(), [&](const Ptr &lhs, const Ptr &rhs) { return comparator(*lhs, *rhs); });
        return copy;
    }

    size_t size() const { return data_.size(); }

    void clear() {
        data_.clear();
        nextId_ = 1;
    }

    void syncNextId(int id) { nextId_ = std::max(nextId_, id + 1); }

private:
    std::vector<Ptr> data_;
    int nextId_ = 1;
};

} // namespace storage

class DealershipService {
public:
    DealershipService()
        : dataDir_("data"), carFile_(dataDir_ / "cars.txt"), customerFile_(dataDir_ / "clients.txt"),
          orderFile_(dataDir_ / "orders.bin") {}

    void initialize() {
        ensureDataDirs();
        loadAll();
    }

    void loadAll() {
        loadCars();
        loadCustomers();
        loadOrders();
    }

    void saveAll() const {
        saveCars();
        saveCustomers();
        saveOrders();
    }

    storage::Repository<model::Car> &cars() { return cars_; }
    storage::Repository<model::Customer> &customers() { return customers_; }
    storage::Repository<model::Order> &orders() { return orders_; }

    std::shared_ptr<model::Order> createOrder(int carId, int customerId, int quantity) {
        auto car = cars_.find(carId);
        if (!car) {
            throw std::runtime_error("Автомобиль не найден");
        }
        auto customer = customers_.find(customerId);
        if (!customer) {
            throw std::runtime_error("Клиент не найден");
        }
        if (quantity > car->getStock()) {
            throw std::runtime_error("Недостаточно автомобилей на складе");
        }
        car->setStock(car->getStock() - quantity);
        auto now = std::time(nullptr);
        auto order = std::make_shared<model::Order>(0, carId, customerId, quantity, car->price(), now);
        orders_.store(order);
        return order;
    }

    void generateReport(const std::filesystem::path &path) const {
        std::filesystem::create_directories(path.parent_path());
        std::ofstream out(path);
        if (!out.is_open()) {
            throw std::runtime_error("Не удалось создать отчет");
        }
        double total = 0.0;
        auto orderList = orders_.sorted([](const model::Order &lhs, const model::Order &rhs) { return lhs.timestamp() < rhs.timestamp(); });
        for (const auto &order : orderList) {
            order->print(out);
            out << '\n';
            total += order->totalWithTax();
        }
        out << "Итого (с налогом): " << total << '\n';
    }

    std::vector<storage::Repository<model::Car>::Ptr> searchCars(const std::string &keyword) const {
        auto loweredKeyword = keyword;
        std::transform(loweredKeyword.begin(), loweredKeyword.end(), loweredKeyword.begin(), [](unsigned char c) {
            return static_cast<char>(std::tolower(c));
        });
        return cars_.filter([&](const model::Car &car) {
            auto value = car.getBrand() + " " + car.getModel();
            std::string lowered;
            lowered.reserve(value.size());
            for (char symbol : value) {
                lowered.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(symbol))));
            }
            return lowered.find(loweredKeyword) != std::string::npos;
        });
    }

    std::vector<storage::Repository<model::Car>::Ptr> filterCarsByPrice(double minPrice, double maxPrice) const {
        return cars_.filter([&](const model::Car &car) {
            double finalPrice = car.price();
            return finalPrice >= minPrice && finalPrice <= maxPrice;
        });
    }

private:
    void ensureDataDirs() const {
        std::filesystem::create_directories(dataDir_);
        std::filesystem::create_directories("reports");
    }

    void loadCars() {
        cars_.clear();
        std::ifstream input(carFile_);
        if (!input.is_open()) {
            return;
        }
        std::string line;
        while (std::getline(input, line)) {
            if (line.empty()) {
                continue;
            }
            std::stringstream ss(line);
            std::vector<std::string> tokens;
            std::string token;
            while (std::getline(ss, token, ';')) {
                tokens.push_back(token);
            }
            if (tokens.size() < 7) {
                continue;
            }
            int id = std::stoi(tokens[0]);
            const std::string &type = tokens[1];
            std::string brand = tokens[2];
            std::string modelName = tokens[3];
            int year = std::stoi(tokens[4]);
            double basePrice = std::stod(tokens[5]);
            int stock = std::stoi(tokens[6]);
            std::shared_ptr<model::Car> carPtr;
            if (type == "Electric" && tokens.size() >= 8) {
                double battery = std::stod(tokens[7]);
                carPtr = std::make_shared<model::ElectricCar>(id, brand, modelName, year, basePrice, stock, battery);
            } else {
                std::string transmission = tokens.size() >= 8 ? tokens[7] : "Автомат";
                carPtr = std::make_shared<model::Car>(id, brand, modelName, year, basePrice, stock, transmission);
            }
            cars_.store(carPtr);
        }
    }

    void saveCars() const {
        std::ofstream output(carFile_);
        if (!output.is_open()) {
            throw std::runtime_error("Не удалось сохранить автомобили");
        }
        for (const auto &car : cars_.all()) {
            if (auto electric = std::dynamic_pointer_cast<model::ElectricCar>(car)) {
                output << car->getId() << ";Electric;" << car->getBrand() << ';' << car->getModel() << ';' << car->getYear() << ';'
                       << car->getBasePrice() << ';' << car->getStock() << ';' << electric->getBattery() << '\n';
            } else {
                output << car->getId() << ";ICE;" << car->getBrand() << ';' << car->getModel() << ';' << car->getYear() << ';'
                       << car->getBasePrice() << ';' << car->getStock() << ';' << car->getTransmission() << '\n';
            }
        }
    }

    void loadCustomers() {
        customers_.clear();
        std::ifstream input(customerFile_);
        if (!input.is_open()) {
            return;
        }
        std::string line;
        while (std::getline(input, line)) {
            if (line.empty()) {
                continue;
            }
            std::stringstream ss(line);
            std::vector<std::string> tokens;
            std::string token;
            while (std::getline(ss, token, ';')) {
                tokens.push_back(token);
            }
            if (tokens.size() < 4) {
                continue;
            }
            int id = std::stoi(tokens[0]);
            auto customer = std::make_shared<model::Customer>(id, tokens[1], tokens[2], tokens[3]);
            customers_.store(customer);
        }
    }

    void saveCustomers() const {
        std::ofstream output(customerFile_);
        if (!output.is_open()) {
            throw std::runtime_error("Не удалось сохранить клиентов");
        }
        for (const auto &customer : customers_.all()) {
            output << customer->getId() << ';' << customer->getName() << ';' << customer->getPhone() << ';'
                   << customer->getEmail() << '\n';
        }
    }

    void loadOrders() {
        orders_.clear();
        std::ifstream input(orderFile_, std::ios::binary);
        if (!input.is_open()) {
            return;
        }
        size_t count = 0;
        input.read(reinterpret_cast<char *>(&count), sizeof(count));
        for (size_t i = 0; i < count; ++i) {
            struct Record {
                int id;
                int carId;
                int customerId;
                int quantity;
                double unitPrice;
                std::time_t timestamp;
            } record{};
            input.read(reinterpret_cast<char *>(&record), sizeof(record));
            if (!input) {
                break;
            }
            auto order = std::make_shared<model::Order>(record.id, record.carId, record.customerId, record.quantity,
                                                        record.unitPrice, record.timestamp);
            orders_.store(order);
        }
    }

    void saveOrders() const {
        std::ofstream output(orderFile_, std::ios::binary);
        if (!output.is_open()) {
            throw std::runtime_error("Не удалось сохранить заказы");
        }
        auto allOrders = orders_.all();
        size_t count = allOrders.size();
        output.write(reinterpret_cast<const char *>(&count), sizeof(count));
        for (const auto &order : allOrders) {
            struct Record {
                int id;
                int carId;
                int customerId;
                int quantity;
                double unitPrice;
                std::time_t timestamp;
            } record{order->getId(), order->carId(), order->customerId(), order->quantity(),
                     order->total() / order->quantity(), order->timestamp()};
            output.write(reinterpret_cast<const char *>(&record), sizeof(record));
        }
    }

    storage::Repository<model::Car> cars_;
    storage::Repository<model::Customer> customers_;
    storage::Repository<model::Order> orders_;
    std::filesystem::path dataDir_;
    std::filesystem::path carFile_;
    std::filesystem::path customerFile_;
    std::filesystem::path orderFile_;
};

class Menu {
public:
    Menu(std::shared_ptr<DealershipService> service, std::shared_ptr<security::AuthService> auth)
        : service_(std::move(service)), auth_(std::move(auth)) {}

    void run() {
        showWelcome();
        login();
        mainLoop();
    }

private:
    void showWelcome() const {
        std::cout << "Автоматизированная система учета продаж автомобилей" << std::endl;
        std::cout << "Доступные роли: менеджер, продавец-консультант, наблюдатель" << std::endl;
    }

    void login() {
        while (true) {
            std::string username = promptLine("Введите логин: ");
            std::string password = promptLine("Введите пароль: ");
            auto user = auth_->authenticate(username, password);
            if (user) {
                currentUser_ = user;
                std::cout << "Здравствуйте, " << currentUser_->title() << " (" << currentUser_->getUsername() << ")!\n";
                break;
            }
            std::cout << "Неверный логин или пароль. Попробуйте снова.\n";
        }
    }

    void mainLoop() {
        int choice = -1;
        while (choice != 0) {
            showMenu();
            choice = promptInt("Выберите пункт меню: ");
            try {
                handleChoice(choice);
            } catch (const std::exception &ex) {
                std::cout << "Ошибка: " << ex.what() << "\n";
            }
        }
        service_->saveAll();
        std::cout << "Изменения сохранены. До свидания!\n";
    }

    void showMenu() const {
        std::cout << "\n--- Главное меню ---\n"
                  << "1. Просмотр автопарка\n"
                  << "2. Добавить автомобиль\n"
                  << "3. Редактировать автомобиль\n"
                  << "4. Удалить автомобиль\n"
                  << "5. Поиск автомобиля\n"
                  << "6. Фильтрация по цене\n"
                  << "7. Просмотр клиентов\n"
                  << "8. Добавить клиента\n"
                  << "9. Редактировать клиента\n"
                  << "10. Удалить клиента\n"
                  << "11. Оформить заказ\n"
                  << "12. Просмотр заказов\n"
                  << "13. Экспорт отчета по продажам\n"
                  << "14. Управление пользователями" << (isManager() ? "" : " (только просмотр)") << "\n"
                  << "0. Выход\n";
    }

    void handleChoice(int choice) {
        switch (choice) {
        case 1:
            listCars();
            break;
        case 2:
            requireSalesRole();
            addCar();
            break;
        case 3:
            requireSalesRole();
            editCar();
            break;
        case 4:
            requireManager();
            deleteCar();
            break;
        case 5:
            searchCars();
            break;
        case 6:
            filterCars();
            break;
        case 7:
            listCustomers();
            break;
        case 8:
            requireSalesRole();
            addCustomer();
            break;
        case 9:
            requireSalesRole();
            editCustomer();
            break;
        case 10:
            requireManager();
            deleteCustomer();
            break;
        case 11:
            requireSalesRole();
            createOrder();
            break;
        case 12:
            listOrders();
            break;
        case 13:
            exportReport();
            break;
        case 14:
            manageUsers();
            break;
        case 0:
            break;
        default:
            std::cout << "Неизвестная команда.\n";
        }
    }

    void listCars() const {
        auto cars = service_->cars().sorted([](const model::Car &lhs, const model::Car &rhs) { return lhs.price() < rhs.price(); });
        if (cars.empty()) {
            std::cout << "Список автомобилей пуст.\n";
            return;
        }
        for (const auto &car : cars) {
            std::cout << *car << "\n";
        }
        std::cout << "Всего автомобилей: " << cars.size() << ", произведено: " << model::Car::getProducedCount() << "\n";
    }

    void addCar() {
        std::string type = promptLine("Тип (ice/electric): ");
        std::string brand = promptLine("Марка: ");
        std::string model = promptLine("Модель: ");
        int year = promptInt("Год выпуска: ", 1900, 2100);
        double price = promptDouble("Базовая стоимость: ", 1.0, 1'000'000'000.0);
        int stock = promptInt("Количество на складе: ", 0, 10'000);
        std::shared_ptr<model::Car> car;
        if (type == "electric") {
            double battery = promptDouble("Емкость батареи (кВт*ч): ", 1.0, 2'000.0);
            car = std::make_shared<model::ElectricCar>(0, brand, model, year, price, stock, battery);
        } else {
            std::string transmission = promptLine("Тип коробки (авто/мех): ");
            car = std::make_shared<model::Car>(0, brand, model, year, price, stock, transmission);
        }
        service_->cars().store(car);
        std::cout << "Автомобиль добавлен с идентификатором " << car->getId() << "\n";
    }

    void editCar() {
        int id = promptInt("Введите ID автомобиля для редактирования: ", 1);
        auto car = service_->cars().find(id);
        if (!car) {
            std::cout << "Автомобиль не найден.\n";
            return;
        }
        std::cout << "Текущие данные: " << *car << "\n";
        double price = promptDouble("Новая базовая цена: ", 1.0, 1'000'000'000.0);
        int stock = promptInt("Новое количество: ", 0, 10'000);
        car->setBasePrice(price);
        car->setStock(stock);
        std::cout << "Данные обновлены.\n";
    }

    void deleteCar() {
        int id = promptInt("Введите ID автомобиля для удаления: ", 1);
        if (service_->cars().remove(id)) {
            std::cout << "Автомобиль удален.\n";
        } else {
            std::cout << "Автомобиль не найден.\n";
        }
    }

    void searchCars() {
        std::string keyword = promptLine("Введите ключевое слово: ");
        auto results = service_->searchCars(keyword);
        if (results.empty()) {
            std::cout << "Совпадения не найдены.\n";
            return;
        }
        for (const auto &car : results) {
            std::cout << *car << "\n";
        }
    }

    void filterCars() {
        double minPrice = promptDouble("Минимальная цена: ", 0.0, 1'000'000'000.0);
        double maxPrice = promptDouble("Максимальная цена: ", minPrice, 1'000'000'000.0);
        auto results = service_->filterCarsByPrice(minPrice, maxPrice);
        if (results.empty()) {
            std::cout << "Нет автомобилей в указанном диапазоне.\n";
            return;
        }
        for (const auto &car : results) {
            std::cout << *car << "\n";
        }
    }

    void listCustomers() const {
        auto customers = service_->customers().sorted([](const model::Customer &lhs, const model::Customer &rhs) {
            return lhs.getName() < rhs.getName();
        });
        if (customers.empty()) {
            std::cout << "Список клиентов пуст.\n";
            return;
        }
        for (const auto &customer : customers) {
            std::cout << *customer << "\n";
        }
    }

    void addCustomer() {
        std::string name = promptLine("Имя клиента: ");
        std::string phone = promptLine("Телефон: ");
        std::string email = promptLine("Email: ");
        auto customer = std::make_shared<model::Customer>(0, name, phone, email);
        service_->customers().store(customer);
        std::cout << "Клиент добавлен с ID " << customer->getId() << "\n";
    }

    void editCustomer() {
        int id = promptInt("ID клиента: ", 1);
        auto customer = service_->customers().find(id);
        if (!customer) {
            std::cout << "Клиент не найден.\n";
            return;
        }
        std::cout << "Текущие данные: " << *customer << "\n";
        customer->setPhone(promptLine("Новый телефон: "));
        customer->setEmail(promptLine("Новый email: "));
        std::cout << "Данные клиента обновлены.\n";
    }

    void deleteCustomer() {
        int id = promptInt("ID клиента: ", 1);
        if (service_->customers().remove(id)) {
            std::cout << "Клиент удален.\n";
        } else {
            std::cout << "Клиент не найден.\n";
        }
    }

    void createOrder() {
        int carId = promptInt("ID автомобиля: ", 1);
        int customerId = promptInt("ID клиента: ", 1);
        int quantity = promptInt("Количество: ", 1, 1000);
        auto order = service_->createOrder(carId, customerId, quantity);
        std::cout << "Заказ создан: " << *order << "\n";
    }

    void listOrders() const {
        auto orders = service_->orders().sorted([](const model::Order &lhs, const model::Order &rhs) {
            return lhs.timestamp() < rhs.timestamp();
        });
        if (orders.empty()) {
            std::cout << "Заказов пока нет.\n";
            return;
        }
        for (const auto &order : orders) {
            std::cout << *order << "\n";
        }
    }

    void exportReport() {
        std::filesystem::path reportPath = std::filesystem::path("reports") / "order_report.txt";
        service_->generateReport(reportPath);
        std::cout << "Отчет сохранен в " << reportPath << "\n";
    }

    void manageUsers() {
        if (!isManager()) {
            std::cout << "Недостаточно прав.\n";
            return;
        }
        std::string username = promptLine("Введите новый логин: ");
        std::string password = promptLine("Введите пароль: ");
        std::string roleInput = promptLine("Роль (manager/salesperson/viewer): ");
        security::Role role = security::roleFromString(roleInput);
        if (auth_->registerUser(username, password, role)) {
            std::cout << "Пользователь добавлен.\n";
        } else {
            std::cout << "Пользователь с таким логином уже существует.\n";
        }
    }

    bool isManager() const { return currentUser_->getRole() == security::Role::Manager; }
    bool isSalesOrHigher() const { return currentUser_->getRole() != security::Role::Viewer; }

    void requireManager() const {
        if (!isManager()) {
            throw std::runtime_error("Доступ запрещен: требуется роль менеджера");
        }
    }

    void requireSalesRole() const {
        if (!isSalesOrHigher()) {
            throw std::runtime_error("Доступ запрещен: требуется роль продавца или менеджера");
        }
    }

    int promptInt(const std::string &message, int minValue = std::numeric_limits<int>::min(),
                  int maxValue = std::numeric_limits<int>::max()) const {
        int value;
        while (true) {
            std::cout << message;
            if ((std::cin >> value) && value >= minValue && value <= maxValue) {
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                return value;
            }
            std::cout << "Некорректное значение.\n";
            std::cin.clear();
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        }
    }

    double promptDouble(const std::string &message, double minValue, double maxValue) const {
        double value;
        while (true) {
            std::cout << message;
            if ((std::cin >> value) && value >= minValue && value <= maxValue) {
                std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
                return value;
            }
            std::cout << "Некорректное значение.\n";
            std::cin.clear();
            std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
        }
    }

    std::string promptLine(const std::string &message) const {
        std::cout << message;
        std::string value;
        std::getline(std::cin, value);
        return value;
    }

    std::shared_ptr<DealershipService> service_;
    std::shared_ptr<security::AuthService> auth_;
    std::shared_ptr<security::User> currentUser_;
};

} // namespace autosalon

int main() {
    using namespace autosalon;
    try {
        auto service = std::make_shared<DealershipService>();
        service->initialize();

        auto authStorage = std::filesystem::path("data") / "users.txt";
        auto authService = std::make_shared<security::AuthService>(authStorage);
        authService->load();
        authService->ensureDefaultAdmin();

        std::unique_ptr<Menu> menu = std::make_unique<Menu>(service, authService);
        menu->run();
    } catch (const std::exception &ex) {
        std::cerr << "Критическая ошибка: " << ex.what() << std::endl;
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
