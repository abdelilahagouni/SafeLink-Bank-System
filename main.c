#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <ctype.h>
#include <conio.h>

#define MAX_DATA_LEN 256

/* ====== Color codes for nicer UI (work in MSYS2 / most terminals) ====== */
#define COLOR_RED    "\x1b[31m"
#define COLOR_GREEN  "\x1b[32m"
#define COLOR_YELLOW "\x1b[33m"
#define COLOR_CYAN   "\x1b[36m"
#define COLOR_RESET  "\x1b[0m"

/* ============================================================
 * SafeLink Bank – Secure Transaction Simulator v2
 *
 * 2 logical senders:
 *   - Sender 1: Mobile Banking Client
 *   - Sender 2: ATM Client
 *
 * 1 receiver:
 *   - SafeLink Verification Engine
 *
 * Features:
 *   - Simple account DB (name + PIN + balance)
 *   - PIN verification with masked input (***)
 *   - Insufficient balance checks
 *   - Parity / CRC16 / CHECKSUM
 *   - 7 Error injection types
 *   - Valid transactions update balances
 *   - Corrupted transactions logged to fraud_log.txt
 * ============================================================
 */

/* ----------------- Account model ----------------- */

typedef struct {
    char name[32];
    char pin[8];     /* e.g. "1234" */
    double balance;
} Account;

/* Hardcoded small DB */
Account accounts[] = {
    { "forbes", "1234", 1000.00 },
    { "salma",  "2222",  850.00 },
    { "walid",  "3333",  500.00 }
};
const int ACCOUNT_COUNT = sizeof(accounts) / sizeof(accounts[0]);

/* ----------------- Utility: bit counting ------------------- */

static int count_bits(unsigned char b) {
    int c = 0;
    while (b) {
        b &= (unsigned char)(b - 1);
        c++;
    }
    return c;
}

/* ========== Error detection methods ========== */

/* 1) Parity: return '0' or '1' as string */
void compute_parity(const char *data, char out[2]) {
    int ones = 0;
    for (size_t i = 0; data[i]; ++i) {
        ones += count_bits((unsigned char)data[i]);
    }
    out[0] = (ones % 2 == 0) ? '0' : '1';  /* even parity */
    out[1] = '\0';
}

/* 2) CRC16-CCITT */
uint16_t crc16_ccitt(const unsigned char *data, size_t len) {
    uint16_t crc = 0xFFFF;
    for (size_t i = 0; i < len; ++i) {
        crc ^= (uint16_t)data[i] << 8;
        for (int bit = 0; bit < 8; ++bit) {
            if (crc & 0x8000) {
                crc = (uint16_t)((crc << 1) ^ 0x1021);
            } else {
                crc <<= 1;
            }
        }
    }
    return crc;
}

/* 3) Internet checksum (16-bit) */
uint16_t internet_checksum(const unsigned char *data, size_t len) {
    uint32_t sum = 0;
    size_t i = 0;

    while (i + 1 < len) {
        uint16_t word = (uint16_t)data[i] << 8 | (uint16_t)data[i + 1];
        sum += word;
        if (sum & 0x10000) {
            sum = (sum & 0xFFFF) + 1;  /* wrap */
        }
        i += 2;
    }
    if (i < len) {
        uint16_t word = (uint16_t)data[i] << 8;
        sum += word;
        if (sum & 0x10000) {
            sum = (sum & 0xFFFF) + 1;
        }
    }
    return (uint16_t)~sum;
}

/* Wrapper: compute control info string according to method */
void compute_control(const char *method, const char *data, char control_out[32]) {
    if (strcmp(method, "PARITY") == 0) {
        char p[2];
        compute_parity(data, p);
        snprintf(control_out, 32, "%s", p);
    } else if (strcmp(method, "CRC16") == 0) {
        uint16_t crc = crc16_ccitt((const unsigned char*)data, strlen(data));
        snprintf(control_out, 32, "%04X", crc);
    } else if (strcmp(method, "CHECKSUM") == 0) {
        uint16_t cs = internet_checksum((const unsigned char*)data, strlen(data));
        snprintf(control_out, 32, "%04X", cs);
    } else {
        snprintf(control_out, 32, "UNK");
    }
}

/* ========== Error injection methods (server) ========== */

char random_printable_char(void) {
    return (char)('A' + rand() % 26);
}

void inject_bit_flip(char *data) {
    size_t len = strlen(data);
    if (len == 0) return;
    size_t idx = rand() % len;
    int bit = rand() % 8;
    data[idx] ^= (char)(1 << bit);
}

void inject_char_substitution(char *data) {
    size_t len = strlen(data);
    if (len == 0) return;
    size_t idx = rand() % len;
    data[idx] = random_printable_char();
}

void inject_char_deletion(char *data) {
    size_t len = strlen(data);
    if (len <= 1) return;
    size_t idx = rand() % len;
    for (size_t i = idx; i < len; ++i) {
        data[i] = data[i + 1];
    }
}

void inject_char_insertion(char *data) {
    size_t len = strlen(data);
    if (len >= MAX_DATA_LEN - 1) return;
    size_t idx = rand() % (len + 1);
    for (size_t i = len + 1; i > idx; --i) {
        data[i] = data[i - 1];
    }
    data[idx] = random_printable_char();
}

void inject_char_swapping(char *data) {
    size_t len = strlen(data);
    if (len < 2) return;
    size_t idx = rand() % (len - 1);
    char tmp = data[idx];
    data[idx] = data[idx + 1];
    data[idx + 1] = tmp;
}

void inject_multiple_bit_flips(char *data) {
    size_t len = strlen(data);
    if (len == 0) return;
    int flips = 1 + rand() % 5;
    for (int i = 0; i < flips; ++i) {
        inject_bit_flip(data);
    }
}

void inject_burst_error(char *data) {
    size_t len = strlen(data);
    if (len < 3) return;
    size_t burst_len = 3 + rand() % 6;  /* 3–8 */
    if (burst_len > len) burst_len = len;
    size_t start = rand() % (len - burst_len + 1);
    for (size_t i = start; i < start + burst_len; ++i) {
        data[i] = random_printable_char();
    }
}

void apply_error_injection(int choice, char *data) {
    switch (choice) {
        case 0:
            break;
        case 1:
            inject_bit_flip(data);
            break;
        case 2:
            inject_char_substitution(data);
            break;
        case 3:
            inject_char_deletion(data);
            break;
        case 4:
            inject_char_insertion(data);
            break;
        case 5:
            inject_char_swapping(data);
            break;
        case 6:
            inject_multiple_bit_flips(data);
            break;
        case 7:
            inject_burst_error(data);
            break;
        default:
            printf(COLOR_YELLOW "Invalid error choice, sending without error.\n" COLOR_RESET);
            break;
    }
}

/* ========== Account / banking helpers ========== */

int find_account_index(const char *name) {
    for (int i = 0; i < ACCOUNT_COUNT; ++i) {
        if (strcmp(accounts[i].name, name) == 0) {
            return i;
        }
    }
    return -1;
}

void print_account_table(void) {
    printf("\n" COLOR_CYAN "------ Current Account Balances ------" COLOR_RESET "\n");
    printf("%-10s | %-6s | %-10s\n", "Name", "PIN", "Balance");
    printf("-------------------------------------\n");
    for (int i = 0; i < ACCOUNT_COUNT; ++i) {
        printf("%-10s | %-6s | %8.2f\n",
               accounts[i].name,
               accounts[i].pin,
               accounts[i].balance);
    }
    printf("-------------------------------------\n\n");
}

/* PIN input with masking (****) */
void get_masked_input(char *buffer, size_t size) {
    size_t i = 0;
    while (1) {
        int ch = _getch();  /* read without echo */
        if (ch == '\r') {   /* Enter */
            buffer[i] = '\0';
            printf("\n");
            break;
        } else if (ch == '\b') { /* Backspace */
            if (i > 0) {
                i--;
                buffer[i] = '\0';
                printf("\b \b");
            }
        } else if (isdigit(ch) && i < size - 1) {
            buffer[i++] = (char)ch;
            printf("*");
        }
    }
}

int verify_pin(const Account *acc) {
    char input[32];
    for (int tries = 0; tries < 3; ++tries) {
        printf("Enter PIN for account '%s': ", acc->name);
        fflush(stdout);
        get_masked_input(input, sizeof(input));

        if (strcmp(input, acc->pin) == 0) {
            return 1;   /* success */
        }
        printf(COLOR_RED "Incorrect PIN. " COLOR_RESET "(%d tries left)\n",
               2 - tries);
    }
    return 0;  /* failed */
}

/* Update balances after a valid transaction */
void apply_transaction(int from_idx, int to_idx, double amount) {
    accounts[from_idx].balance -= amount;
    accounts[to_idx].balance   += amount;

    printf(COLOR_GREEN "\n*** TRANSACTION APPLIED ***\n" COLOR_RESET);
    printf("From: %s  (-%.2f)\n", accounts[from_idx].name, amount);
    printf("To  : %s  (+%.2f)\n", accounts[to_idx].name, amount);

    print_account_table();
}

/* Log corrupted transaction */
void log_fraud(const char *data, const char *method,
               const char *sent_ctrl, const char *computed_ctrl) {
    FILE *f = fopen("fraud_log.txt", "a");
    if (!f) return;
    time_t now = time(NULL);
    char *ts = ctime(&now);
    if (ts) ts[strcspn(ts, "\n")] = '\0'; /* remove newline */
    fprintf(f, "---- FRAUD / CORRUPTED TRANSACTION ----\n");
    fprintf(f, "Time      : %s\n", ts ? ts : "unknown");
    fprintf(f, "Data      : %s\n", data);
    fprintf(f, "Method    : %s\n", method);
    fprintf(f, "Sent Bits : %s\n", sent_ctrl);
    fprintf(f, "Calc Bits : %s\n", computed_ctrl);
    fprintf(f, "----------------------------------------\n\n");
    fclose(f);
}

/* ========== Sender logic ========== */

void build_transaction(int sender_id,
                       int *out_from_idx,
                       int *out_to_idx,
                       double *out_amount,
                       char *out_data,
                       size_t out_size) {
    char from[64], to[64];

    printf("\n=== Sender %d – %s ===\n",
           sender_id,
           sender_id == 1 ? "Mobile Banking Client" : "ATM Client");

    print_account_table();

    printf("From account name : ");
    fflush(stdout);
    if (!fgets(from, sizeof(from), stdin)) {
        out_data[0] = '\0';
        return;
    }
    from[strcspn(from, "\n")] = '\0';

    printf("To account name   : ");
    fflush(stdout);
    if (!fgets(to, sizeof(to), stdin)) {
        out_data[0] = '\0';
        return;
    }
    to[strcspn(to, "\n")] = '\0';

    int from_idx = find_account_index(from);
    int to_idx   = find_account_index(to);

    if (from_idx < 0) {
        printf(COLOR_RED "Error: FROM account '%s' not found.\n" COLOR_RESET, from);
        out_data[0] = '\0';
        return;
    }
    if (to_idx < 0) {
        printf(COLOR_RED "Error: TO account '%s' not found.\n" COLOR_RESET, to);
        out_data[0] = '\0';
        return;
    }
    if (from_idx == to_idx) {
        printf(COLOR_RED "Error: FROM and TO accounts must be different.\n" COLOR_RESET);
        out_data[0] = '\0';
        return;
    }

    if (!verify_pin(&accounts[from_idx])) {
        printf(COLOR_RED "PIN verification failed. Transaction cancelled.\n" COLOR_RESET);
        out_data[0] = '\0';
        return;
    }

    double amount;
    printf("Amount (e.g. 250.50): ");
    fflush(stdout);
    if (scanf("%lf", &amount) != 1) {
        printf(COLOR_RED "Invalid amount. Aborting transaction.\n" COLOR_RESET);
        int ch;
        while ((ch = getchar()) != '\n' && ch != EOF);
        out_data[0] = '\0';
        return;
    }
    int ch;
    while ((ch = getchar()) != '\n' && ch != EOF);

    if (amount <= 0) {
        printf(COLOR_RED "Amount must be > 0.\n" COLOR_RESET);
        out_data[0] = '\0';
        return;
    }
    if (amount > accounts[from_idx].balance) {
        printf(COLOR_RED "Insufficient funds. Available: %.2f\n" COLOR_RESET,
               accounts[from_idx].balance);
        out_data[0] = '\0';
        return;
    }

    snprintf(out_data, out_size,
             "[%s] FROM=%s;TO=%s;AMT=%.2f",
             sender_id == 1 ? "MOBILE" : "ATM",
             accounts[from_idx].name,
             accounts[to_idx].name,
             amount);

    *out_from_idx = from_idx;
    *out_to_idx   = to_idx;
    *out_amount   = amount;
}

/* Choose detection method */
void choose_method(char *method_out, size_t size) {
    int choice;
    printf("\nSelect error detection method:\n");
    printf("  1) PARITY\n");
    printf("  2) CRC16\n");
    printf("  3) CHECKSUM\n");
    printf("Enter choice (1-3): ");
    fflush(stdout);
    if (scanf("%d", &choice) != 1) {
        choice = 2; /* default */
    }
    int ch;
    while ((ch = getchar()) != '\n' && ch != EOF);

    switch (choice) {
        case 1: snprintf(method_out, size, "PARITY");   break;
        case 2: snprintf(method_out, size, "CRC16");    break;
        case 3: snprintf(method_out, size, "CHECKSUM"); break;
        default:
            printf(COLOR_YELLOW "Invalid choice. Using CRC16 by default.\n" COLOR_RESET);
            snprintf(method_out, size, "CRC16");
    }
}

/* Choose error injection method */
int choose_error_injection(void) {
    int choice;
    printf("\n" COLOR_YELLOW "Network Corruptor – select error injection method:" COLOR_RESET "\n");
    printf(" 0) No error\n");
    printf(" 1) Bit flip\n");
    printf(" 2) Character substitution\n");
    printf(" 3) Character deletion\n");
    printf(" 4) Random character insertion\n");
    printf(" 5) Character swapping\n");
    printf(" 6) Multiple bit flips\n");
    printf(" 7) Burst error (3–8 chars)\n");
    printf("Enter choice (0-7): ");
    fflush(stdout);
    if (scanf("%d", &choice) != 1) {
        choice = 0;
    }
    int ch;
    while ((ch = getchar()) != '\n' && ch != EOF);
    return choice;
}

/* ========== Receiver logic ========== */
/* Return 1 if valid, 0 if corrupted. */

int receiver_process(const char *data,
                     const char *method,
                     const char *incoming_control,
                     char *computed_out,
                     size_t computed_size) {
    (void)computed_size; /* not used, but kept for future */
    compute_control(method, data, computed_out);

    printf("\n" COLOR_CYAN "====== SafeLink Verification Engine (Receiver) ======" COLOR_RESET "\n");
    printf("Received Data       : %s\n", data);
    printf("Method              : %s\n", method);
    printf("Sent Check Bits     : %s\n", incoming_control);
    printf("Computed Check Bits : %s\n", computed_out);

    if (strcmp(computed_out, incoming_control) == 0) {
        printf(COLOR_GREEN "Status              : TRANSACTION VALID (DATA CORRECT)\n" COLOR_RESET);
        printf("=====================================================\n");
        return 1;
    } else {
        printf(COLOR_RED "Status              : TRANSACTION CORRUPTED (DATA CORRUPTED)\n" COLOR_RESET);
        printf("=====================================================\n");
        return 0;
    }
}

/* ========== Logo & menu ========== */

void print_logo(void) {
    printf(
        "########################################################\n"
        "#                                                      #\n"
        "#                 SafeLink Bank                        #\n"
        "#       Secure Transaction Simulation System           #\n"
        "#                                                      #\n"
        "########################################################\n"
        "\n"
    );
}

void print_main_menu(void) {
    printf("Main menu:\n");
    printf(" 1) New transaction from Sender 1 (" COLOR_CYAN "Mobile Banking" COLOR_RESET ")\n");
    printf(" 2) New transaction from Sender 2 (" COLOR_CYAN "ATM Client" COLOR_RESET ")\n");
    printf(" 3) Show account balances\n");
    printf(" 0) Exit\n");
    printf("Enter choice: ");
}

/* ============================= main ============================= */

int main(void) {
    srand((unsigned int)time(NULL));

    print_logo();
    print_account_table();

    for (;;) {
        int sender_choice;
        print_main_menu();
        fflush(stdout);

        if (scanf("%d", &sender_choice) != 1) {
            printf(COLOR_RED "Invalid input, exiting.\n" COLOR_RESET);
            break;
        }
        int ch;
        while ((ch = getchar()) != '\n' && ch != EOF);

        if (sender_choice == 0) {
            printf("Goodbye.\n");
            break;
        }

        if (sender_choice == 3) {
            print_account_table();
            continue;
        }

        if (sender_choice != 1 && sender_choice != 2) {
            printf(COLOR_RED "Invalid choice, try again.\n" COLOR_RESET);
            continue;
        }

        int from_idx = -1, to_idx = -1;
        double amount = 0.0;
        char data[MAX_DATA_LEN];

        build_transaction(sender_choice, &from_idx, &to_idx, &amount,
                          data, sizeof(data));
        if (data[0] == '\0') {
            /* Something went wrong or user cancelled */
            continue;
        }

        char method[16];
        choose_method(method, sizeof(method));

        char control[32];
        compute_control(method, data, control);

        printf("\n=== Sender %d builds packet ===\n", sender_choice);
        printf("DATA   : %s\n", data);
        printf("METHOD : %s\n", method);
        printf("CONTROL: %s\n", control);
        printf("Packet to send: %s|%s|%s\n", data, method, control);

        /* Server / Network Corruptor step */
        char corrupted_data[MAX_DATA_LEN];
        snprintf(corrupted_data, sizeof(corrupted_data), "%s", data);

        int err_choice = choose_error_injection();
        apply_error_injection(err_choice, corrupted_data);

        printf("\n=== Network Corruptor (Server) forwards packet ===\n");
        printf("Forwarded DATA : %s\n", corrupted_data);
        printf("METHOD         : %s\n", method);
        printf("CONTROL        : %s\n", control);
        printf("Forwarded packet: %s|%s|%s\n",
               corrupted_data, method, control);

        /* Receiver step */
        char computed_control[32];
        int valid = receiver_process(corrupted_data,
                                     method,
                                     control,
                                     computed_control,
                                     sizeof(computed_control));

        if (valid) {
            apply_transaction(from_idx, to_idx, amount);
        } else {
            printf(COLOR_RED
                   "⚠️  FRAUD ALERT! CORRUPTED TRANSACTION DETECTED!! ⚠️\n"
                   COLOR_RESET);
            log_fraud(corrupted_data, method, control, computed_control);
            printf(COLOR_YELLOW
                   "Details have been securely saved in fraud_log.txt\n"
                   COLOR_RESET);
        }
    }

    return 0;
}
