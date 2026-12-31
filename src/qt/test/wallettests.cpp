// Copyright (c) 2015-2022 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/wallettests.h>
#include <qt/test/util.h>

#include <wallet/coincontrol.h>
#include <interfaces/chain.h>
#include <interfaces/node.h>
#include <interfaces/wallet.h>
#include <key.h>
#include <key_io.h>
#include <pubkey.h>
#include <qt/bitcoinamountfield.h>
#include <qt/bitcoinunits.h>
#include <qt/clientmodel.h>
#include <qt/optionsmodel.h>
#include <qt/overviewpage.h>
#include <qt/platformstyle.h>
#include <qt/psbtoperationsdialog.h>
#include <qt/qvalidatedlineedit.h>
#include <qt/receivecoinsdialog.h>
#include <qt/receiverequestdialog.h>
#include <qt/recentrequeststablemodel.h>
#include <qt/sendcoinsdialog.h>
#include <qt/sendcoinsentry.h>
#include <qt/transactionrecord.h>
#include <qt/transactiontablemodel.h>
#include <qt/transactionview.h>
#include <qt/walletmodel.h>
#include <qt/walletmodeltransaction.h>
#include <script/script.h>
#include <script/solver.h>
#include <test/util/setup_common.h>
#include <validation.h>
#include <wallet/spend.h>
#include <wallet/test/util.h>
#include <wallet/types.h>
#include <wallet/wallet.h>

#include <chrono>
#include <memory>

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QObject>
#include <QPushButton>
#include <QTimer>
#include <QVBoxLayout>
#include <QTextEdit>
#include <QListView>
#include <QDialogButtonBox>

using wallet::AddWallet;
using wallet::CCoinControl;
using wallet::CRecipient;
using wallet::CWallet;
using wallet::CreateMockableWalletDatabase;
using wallet::ISMINE_NO;
using wallet::ISMINE_SPENDABLE;
using wallet::RemoveWallet;
using wallet::WALLET_FLAG_DESCRIPTORS;
using wallet::WALLET_FLAG_DISABLE_PRIVATE_KEYS;
using wallet::WalletContext;
using wallet::WalletDescriptor;
using wallet::WalletRescanReserver;

namespace
{
void ConfirmSendAttempt(QString* text, QMessageBox::StandardButton confirm_type)
{
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (widget->inherits("SendConfirmationDialog")) {
                SendConfirmationDialog* dialog = qobject_cast<SendConfirmationDialog*>(widget);
                if (text) *text = dialog->text();
                QAbstractButton* button = dialog->button(confirm_type);
                const QMessageBox::ButtonRole confirm_role = [confirm_type, button](){
                    if (button) return QMessageBox::InvalidRole;
                    switch (confirm_type) {
                        case QMessageBox::Yes: return QMessageBox::YesRole;
                        case QMessageBox::Cancel: return QMessageBox::NoRole;
                        default: return QMessageBox::InvalidRole;
                    }
                }();
                for (QAbstractButton* maybe_button : dialog->buttons()) {
                    if (dialog->buttonRole(maybe_button) == confirm_role) {
                        button = maybe_button;
                    } else if (maybe_button->text().startsWith("Override")) {
                        button = maybe_button;
                        break;
                    }
                }
                button->setEnabled(true);
                button->click();
                if (!button->text().startsWith("Override")) return;
            }
        }

    // Try again
    QTimer::singleShot(0, [text, confirm_type]{
        ConfirmSendAttempt(text, confirm_type);
    });
}

//! Press "Yes" or "Cancel" buttons in modal send confirmation dialog.
void ConfirmSend(QString* text = nullptr, QMessageBox::StandardButton confirm_type = QMessageBox::Yes)
{
    QTimer::singleShot(0, [text, confirm_type]{
        ConfirmSendAttempt(text, confirm_type);
    });
}

//! A P2MR payee that no wallet in these tests owns. BTX sends only to P2MR.
CTxDestination P2MRPayee()
{
    return WitnessV2P2MR{uint256::ONE};
}

//! Send coins to address and return txid.
uint256 SendCoins(CWallet& wallet, SendCoinsDialog& sendCoinsDialog, const CTxDestination& address, CAmount amount, bool rbf,
                  QMessageBox::StandardButton confirm_type = QMessageBox::Yes)
{
    QVBoxLayout* entries = sendCoinsDialog.findChild<QVBoxLayout*>("entries");
    SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
    entry->findChild<QValidatedLineEdit*>("payTo")->setText(QString::fromStdString(EncodeDestination(address)));
    entry->findChild<BitcoinAmountField*>("payAmount")->setValue(amount);
    sendCoinsDialog.findChild<QFrame*>("frameFee")
        ->findChild<QFrame*>("frameFeeSelection")
        ->findChild<QCheckBox*>("optInRBF")
        ->setCheckState(rbf ? Qt::Checked : Qt::Unchecked);
    uint256 txid;
    boost::signals2::scoped_connection c(wallet.NotifyTransactionChanged.connect([&txid](const uint256& hash, ChangeType status) {
        if (status == CT_NEW) txid = hash;
    }));
    ConfirmSend(/*text=*/nullptr, confirm_type);
    bool invoked = QMetaObject::invokeMethod(&sendCoinsDialog, "sendButtonClicked", Q_ARG(bool, false));
    assert(invoked);
    return txid;
}

//! Find index of txid in transaction list.
QModelIndex FindTx(const QAbstractItemModel& model, const uint256& txid)
{
    QString hash = QString::fromStdString(txid.ToString());
    int rows = model.rowCount({});
    for (int row = 0; row < rows; ++row) {
        QModelIndex index = model.index(row, 0, {});
        if (model.data(index, TransactionTableModel::TxHashRole) == hash) {
            return index;
        }
    }
    return {};
}

//! Invoke bumpfee on txid and check results.
void BumpFee(TransactionView& view, const uint256& txid, bool expectDisabled, std::string expectError, bool cancel)
{
    QTableView* table = view.findChild<QTableView*>("transactionView");
    QModelIndex index = FindTx(*table->selectionModel()->model(), txid);
    QVERIFY2(index.isValid(), "Could not find BumpFee txid");

    // Select row in table, invoke context menu, and make sure bumpfee action is
    // enabled or disabled as expected.
    QAction* action = view.findChild<QAction*>("bumpFeeAction");
    table->selectionModel()->select(index, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    action->setEnabled(expectDisabled);
    table->customContextMenuRequested({});
    QCOMPARE(action->isEnabled(), !expectDisabled);

    action->setEnabled(true);
    QString text;
    if (expectError.empty()) {
        ConfirmSend(&text, cancel ? QMessageBox::Cancel : QMessageBox::Yes);
    } else {
        ConfirmMessage(&text, 0ms);
    }
    action->trigger();
    QVERIFY(text.indexOf(QString::fromStdString(expectError)) != -1);
}

void CompareBalance(WalletModel& walletModel, CAmount expected_balance, QLabel* balance_label_to_check, bool privacy = false)
{
    BitcoinUnit unit = walletModel.getOptionsModel()->getDisplayUnit();
    QString balanceComparison;
    if (privacy) {
        balanceComparison = BitcoinUnits::formatWithPrivacy(unit, expected_balance, BitcoinUnits::SeparatorStyle::ALWAYS, false);
    } else {
        const QFont font_for_money = walletModel.getOptionsModel()->getFontForMoney(unit);
        balanceComparison = BitcoinUnits::formatHtmlWithUnit(font_for_money, unit, expected_balance, false, BitcoinUnits::SeparatorStyle::ALWAYS);
    }
    QCOMPARE(balance_label_to_check->text().trimmed(), balanceComparison);
}

// Verify the 'useAvailableBalance' functionality. With and without manually selected coins.
// Case 1: No coin control selected coins.
// 'useAvailableBalance' should fill the amount edit box with the total available balance
// Case 2: With coin control selected coins.
// 'useAvailableBalance' should fill the amount edit box with the sum of the selected coins values.
void VerifyUseAvailableBalance(SendCoinsDialog& sendCoinsDialog, const WalletModel& walletModel)
{
    // Verify first entry amount and "useAvailableBalance" button
    QVBoxLayout* entries = sendCoinsDialog.findChild<QVBoxLayout*>("entries");
    QVERIFY(entries->count() == 1); // only one entry
    SendCoinsEntry* send_entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
    QVERIFY(send_entry->getValue().amount == 0);
    // Now click "useAvailableBalance", check updated balance (the entire wallet balance should be set)
    Q_EMIT send_entry->useAvailableBalance(send_entry);
    QVERIFY(send_entry->getValue().amount == walletModel.getCachedBalance().balance);

    // Now manually select two coins and click on "useAvailableBalance". Then check updated balance
    // (only the sum of the selected coins should be set).
    int COINS_TO_SELECT = 2;
    auto coins = walletModel.wallet().listCoins();
    CAmount sum_selected_coins = 0;
    int selected = 0;
    QVERIFY(coins.size() == 1); // context check, coins received only on one destination
    for (const auto& [outpoint, tx_out] : coins.begin()->second) {
        sendCoinsDialog.getCoinControl()->Select(outpoint);
        sum_selected_coins += tx_out.txout.nValue;
        if (++selected == COINS_TO_SELECT) break;
    }
    QVERIFY(selected == COINS_TO_SELECT);

    // Now that we have 2 coins selected, "useAvailableBalance" should update the balance label only with
    // the sum of them.
    Q_EMIT send_entry->useAvailableBalance(send_entry);
    QVERIFY(send_entry->getValue().amount == sum_selected_coins);
}

void SyncUpWallet(const std::shared_ptr<CWallet>& wallet, interfaces::Node& node)
{
    WalletRescanReserver reserver(*wallet);
    reserver.reserve();
    CWallet::ScanResult result = wallet->ScanForWalletTransactions(Params().GetConsensus().hashGenesisBlock, /*start_height=*/0, /*max_height=*/{}, reserver, /*fUpdate=*/true, /*save_progress=*/false);
    QCOMPARE(result.status, CWallet::ScanResult::SUCCESS);
    QCOMPARE(result.last_scanned_block, WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip()->GetBlockHash()));
    QVERIFY(result.last_failed_block.IsNull());
}

std::shared_ptr<CWallet> SetupWatchOnlyWallet(interfaces::Node& node, TestChain100Setup& test)
{
    std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(node.context()->chain.get(), "", CreateMockableWalletDatabase());
    wallet->LoadWallet();
    {
        LOCK(wallet->cs_wallet);
        wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS | WALLET_FLAG_DISABLE_PRIVATE_KEYS);
        // Watch the coinbase key
        FlatSigningProvider provider;
        std::string error;
        auto descs = Parse("combo(" + HexStr(test.coinbaseKey.GetPubKey()) + ")", provider, error, /* require_checksum=*/ false);
        assert(descs.size() == 1);
        WalletDescriptor w_desc(std::move(descs.at(0)), 0, 0, 1, 1);
        if (!wallet->AddWalletDescriptor(w_desc, provider, "", false)) assert(false);
        wallet->SetLastBlockProcessed(105, WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip()->GetBlockHash()));
    }
    SyncUpWallet(wallet, node);
    return wallet;
}

std::shared_ptr<CWallet> SetupDescriptorsWallet(interfaces::Node& node, TestChain100Setup& test)
{
    std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(node.context()->chain.get(), "", CreateMockableWalletDatabase());
    wallet->LoadWallet();
    LOCK(wallet->cs_wallet);
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    wallet->SetupDescriptorScriptPubKeyMans();

    // Add the coinbase key
    FlatSigningProvider provider;
    std::string error;
    auto descs = Parse("combo(" + EncodeSecret(test.coinbaseKey) + ")", provider, error, /* require_checksum=*/ false);
    assert(!descs.empty());
    assert(descs.size() == 1);
    auto& desc = descs.at(0);
    WalletDescriptor w_desc(std::move(desc), 0, 0, 1, 1);
    if (!wallet->AddWalletDescriptor(w_desc, provider, "", false)) assert(false);
    CTxDestination dest = GetDestinationForKey(test.coinbaseKey.GetPubKey(), wallet->m_default_address_type);
    wallet->SetAddressBook(dest, "", wallet::AddressPurpose::RECEIVE);
    wallet->SetLastBlockProcessed(105, WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip()->GetBlockHash()));
    SyncUpWallet(wallet, node);
    wallet->SetBroadcastTransactions(true);
    return wallet;
}

struct MiniGUI {
public:
    SendCoinsDialog sendCoinsDialog;
    TransactionView transactionView;
    OptionsModel optionsModel;
    std::unique_ptr<ClientModel> clientModel;
    std::unique_ptr<WalletModel> walletModel;

    MiniGUI(interfaces::Node& node, const PlatformStyle* platformStyle) : sendCoinsDialog(platformStyle), transactionView(platformStyle), optionsModel(node) {
        bilingual_str error;
        QVERIFY(optionsModel.Init(error));
        clientModel = std::make_unique<ClientModel>(node, &optionsModel, *platformStyle);
    }

    void initModelForWallet(interfaces::Node& node, const std::shared_ptr<CWallet>& wallet, const PlatformStyle* platformStyle)
    {
        WalletContext& context = *node.walletLoader().context();
        AddWallet(context, wallet);
        walletModel = std::make_unique<WalletModel>(interfaces::MakeWallet(context, wallet), *clientModel, platformStyle);
        RemoveWallet(context, wallet, /* load_on_start= */ std::nullopt);
        sendCoinsDialog.setClientModel(clientModel.get());
        sendCoinsDialog.setModel(walletModel.get());
        transactionView.setModel(walletModel.get());
    }

};

//! Simple qt wallet tests.
//
// Test widgets can be debugged interactively calling show() on them and
// manually running the event loop, e.g.:
//
//     sendCoinsDialog.show();
//     QEventLoop().exec();
//
// This also requires overriding the default minimal Qt platform:
//
//     QT_QPA_PLATFORM=xcb     build/bin/test_btx-qt  # Linux
//     QT_QPA_PLATFORM=windows build/bin/test_btx-qt  # Windows
//     QT_QPA_PLATFORM=cocoa   build/bin/test_btx-qt  # macOS
void TestGUI(interfaces::Node& node, const std::shared_ptr<CWallet>& wallet)
{
    // Create widgets for sending coins and listing transactions.
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    MiniGUI mini_gui(node, platformStyle.get());
    mini_gui.initModelForWallet(node, wallet, platformStyle.get());
    WalletModel& walletModel = *mini_gui.walletModel;
    SendCoinsDialog& sendCoinsDialog = mini_gui.sendCoinsDialog;
    TransactionView& transactionView = mini_gui.transactionView;

    // Update walletModel cached balance which will trigger an update for the 'labelBalance' QLabel.
    walletModel.pollBalanceChanged();
    // Check balance in send dialog
    CompareBalance(walletModel, walletModel.wallet().getBalance(), sendCoinsDialog.findChild<QLabel*>("labelBalance"));

    // Check 'UseAvailableBalance' functionality
    VerifyUseAvailableBalance(sendCoinsDialog, walletModel);

    // Send two transactions, and verify they are added to transaction list.
    TransactionTableModel* transactionTableModel = walletModel.getTransactionTableModel();
    // Wallet model notifications are asynchronous; under sanitizers the initial
    // transaction table population can lag behind test setup.
    QTRY_COMPARE_WITH_TIMEOUT(transactionTableModel->rowCount({}), 105, 30000);
    uint256 txid1 = SendCoins(*wallet.get(), sendCoinsDialog, P2MRPayee(), 5 * COIN, /*rbf=*/false);
    uint256 txid2 = SendCoins(*wallet.get(), sendCoinsDialog, P2MRPayee(), 10 * COIN, /*rbf=*/true);
    // Transaction table model updates on a QueuedConnection, so process events to ensure it's updated.
    qApp->processEvents();
    QCOMPARE(transactionTableModel->rowCount({}), 107);
    QVERIFY(FindTx(*transactionTableModel, txid1).isValid());
    QVERIFY(FindTx(*transactionTableModel, txid2).isValid());

    // Call bumpfee. Test canceled fullrbf bump, canceled bip-125-rbf bump, passing bump, and then failing bump.
    BumpFee(transactionView, txid1, /*expectDisabled=*/false, /*expectError=*/{}, /*cancel=*/true);
    BumpFee(transactionView, txid2, /*expectDisabled=*/false, /*expectError=*/{}, /*cancel=*/true);
    BumpFee(transactionView, txid2, /*expectDisabled=*/false, /*expectError=*/{}, /*cancel=*/false);
    BumpFee(transactionView, txid2, /*expectDisabled=*/true, /*expectError=*/"already bumped", /*cancel=*/false);

    // Check current balance on OverviewPage
    OverviewPage overviewPage(platformStyle.get());
    overviewPage.setWalletModel(&walletModel);
    walletModel.pollBalanceChanged(); // Manual balance polling update
    CompareBalance(walletModel, walletModel.wallet().getBalance(), overviewPage.findChild<QLabel*>("labelBalance"), /*privacy=*/true);

    // Check Request Payment button
    ReceiveCoinsDialog receiveCoinsDialog(platformStyle.get());
    receiveCoinsDialog.setModel(&walletModel);
    RecentRequestsTableModel* requestTableModel = walletModel.getRecentRequestsTableModel();

    // Label input
    QLineEdit* labelInput = receiveCoinsDialog.findChild<QLineEdit*>("reqLabel");
    labelInput->setText("TEST_LABEL_1");

    // Amount input
    BitcoinAmountField* amountInput = receiveCoinsDialog.findChild<BitcoinAmountField*>("reqAmount");
    amountInput->setValue(1);

    // Message input
    QLineEdit* messageInput = receiveCoinsDialog.findChild<QLineEdit*>("reqMessage");
    messageInput->setText("TEST_MESSAGE_1");
    int initialRowCount = requestTableModel->rowCount({});
    QPushButton* requestPaymentButton = receiveCoinsDialog.findChild<QPushButton*>("receiveButton");
    requestPaymentButton->click();
    QString address;
    for (QWidget* widget : QApplication::topLevelWidgets()) {
        if (widget->inherits("ReceiveRequestDialog")) {
            ReceiveRequestDialog* receiveRequestDialog = qobject_cast<ReceiveRequestDialog*>(widget);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("payment_header")->text(), QString("Payment information"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("uri_tag")->text(), QString("URI:"));
            QString uri = receiveRequestDialog->QObject::findChild<QLabel*>("uri_content")->text();
            QCOMPARE(uri.count("btx:"), 2);
            QCOMPARE(uri.count("bitcoin:"), 0);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("address_tag")->text(), QString("Address:"));
            QVERIFY(address.isEmpty());
            address = receiveRequestDialog->QObject::findChild<QLabel*>("address_content")->text();
            QVERIFY(!address.isEmpty());

            QCOMPARE(uri.count("amount=0.00000001"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("amount_tag")->text(), QString("Amount:"));
            CompareBalance(walletModel, 1, receiveRequestDialog->QObject::findChild<QLabel*>("amount_content"));

            QCOMPARE(uri.count("label=TEST_LABEL_1"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("label_tag")->text(), QString("Label:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("label_content")->text(), QString("TEST_LABEL_1"));

            QCOMPARE(uri.count("message=TEST_MESSAGE_1"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("message_tag")->text(), QString("Message:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("message_content")->text(), QString("TEST_MESSAGE_1"));
        }
    }

    // Clear button
    QPushButton* clearButton = receiveCoinsDialog.findChild<QPushButton*>("clearButton");
    clearButton->click();
    QCOMPARE(labelInput->text(), QString(""));
    QCOMPARE(amountInput->value(), CAmount(0));
    QCOMPARE(messageInput->text(), QString(""));

    // Check addition to history
    int currentRowCount = requestTableModel->rowCount({});
    QCOMPARE(currentRowCount, initialRowCount+1);

    // Check addition to wallet
    std::vector<std::string> requests = walletModel.wallet().getAddressReceiveRequests();
    QCOMPARE(requests.size(), size_t{1});
    RecentRequestEntry entry;
    DataStream{MakeUCharSpan(requests[0])} >> entry;
    QCOMPARE(entry.nVersion, int{1});
    QCOMPARE(entry.id, int64_t{1});
    QVERIFY(entry.date.isValid());
    QCOMPARE(entry.recipient.address, address);
    QCOMPARE(entry.recipient.label, QString{"TEST_LABEL_1"});
    QCOMPARE(entry.recipient.amount, CAmount{1});
    QCOMPARE(entry.recipient.message, QString{"TEST_MESSAGE_1"});
    QCOMPARE(entry.recipient.sPaymentRequest, std::string{});
    QCOMPARE(entry.recipient.authenticatedMerchant, QString{});

    // Check Remove button
    QTableView* table = receiveCoinsDialog.findChild<QTableView*>("recentRequestsView");
    table->selectRow(currentRowCount-1);
    QPushButton* removeRequestButton = receiveCoinsDialog.findChild<QPushButton*>("removeRequestButton");
    removeRequestButton->click();
    QCOMPARE(requestTableModel->rowCount({}), currentRowCount-1);

    // Check removal from wallet
    QCOMPARE(walletModel.wallet().getAddressReceiveRequests().size(), size_t{0});
}

//! Bump the fee of a send from a locked, encrypted P2MR wallet. A locked wallet
//! holds no PQ seeds, so it cannot build the replacement until it is unlocked:
//! the fee bump must ask for the passphrase first, as Send does.
void TestGUIBumpFeeLocked(interfaces::Node& node, const std::shared_ptr<CWallet>& funder)
{
    const SecureString passphrase{"bumpfee while locked"};
    const CFeeRate fee_rate{10'000};

    // EncryptWallet() sets up fresh P2MR descriptors and leaves the wallet locked.
    std::shared_ptr<CWallet> pq_wallet = std::make_shared<CWallet>(node.context()->chain.get(), "", CreateMockableWalletDatabase());
    pq_wallet->LoadWallet();
    {
        LOCK(pq_wallet->cs_wallet);
        pq_wallet->m_keypool_size = 2; // PQ key derivation is slow, and two keys per chain are enough here
        pq_wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        const CBlockIndex* tip{WITH_LOCK(node.context()->chainman->GetMutex(), return node.context()->chainman->ActiveChain().Tip())};
        pq_wallet->SetLastBlockProcessed(tip->nHeight, tip->GetBlockHash());
    }
    pq_wallet->SetBroadcastTransactions(true);
    QVERIFY(pq_wallet->EncryptWallet(passphrase));
    QVERIFY(pq_wallet->IsLocked());
    const auto dest{pq_wallet->GetNewDestination(OutputType::P2MR, "")};
    QVERIFY(dest);

    // Fund it with an unconfirmed payment (no block, so the later tests see the same chain).
    CTransactionRef funding;
    {
        LOCK(funder->cs_wallet);
        CCoinControl coin_control;
        coin_control.m_feerate = fee_rate;
        coin_control.m_min_depth = 1;
        auto res{wallet::CreateTransaction(*funder, {CRecipient{*dest, 10 * COIN, /*fSubtractFeeFromAmount=*/false}}, /*change_pos=*/std::nullopt, coin_control)};
        QVERIFY(res);
        funding = res->tx;
    }
    funder->CommitTransaction(funding, /*mapValue=*/{}, /*orderForm=*/{});
    QVERIFY(node.context()->chain->isInMempool(funding->GetHash()));
    pq_wallet->transactionAddedToMempool(funding);

    // Send with RBF while unlocked, then lock again.
    const auto pay_to{funder->GetNewDestination(OutputType::P2MR, "")};
    QVERIFY(pay_to);
    QVERIFY(pq_wallet->Unlock(passphrase));
    uint256 txid;
    {
        LOCK(pq_wallet->cs_wallet);
        CCoinControl coin_control;
        coin_control.m_feerate = fee_rate;
        coin_control.m_signal_bip125_rbf = true;
        coin_control.m_include_unsafe_inputs = true; // the funding payment is unconfirmed
        auto res{wallet::CreateTransaction(*pq_wallet, {CRecipient{*pay_to, 1 * COIN, /*fSubtractFeeFromAmount=*/false}}, /*change_pos=*/std::nullopt, coin_control)};
        QVERIFY(res);
        txid = res->tx->GetHash();
        pq_wallet->CommitTransaction(res->tx, /*mapValue=*/{}, /*orderForm=*/{});
    }
    QVERIFY(node.context()->chain->isInMempool(txid));
    QVERIFY(pq_wallet->Lock());

    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    MiniGUI mini_gui(node, platformStyle.get());
    mini_gui.initModelForWallet(node, pq_wallet, platformStyle.get());
    WalletModel& walletModel = *mini_gui.walletModel;
    QCOMPARE(walletModel.getEncryptionStatus(), WalletModel::Locked);

    // Stand in for the passphrase dialog that the GUI opens on requireUnlock().
    int unlock_requests{0};
    QObject::connect(&walletModel, &WalletModel::requireUnlock, [&] {
        ++unlock_requests;
        walletModel.setWalletLocked(/*locked=*/false, passphrase);
    });

    // Press Send on the fee bump confirmation; record any other message box,
    // which is the "Fee bump error" box.
    QString confirm_text;
    QString error_text;
    QTimer timer;
    timer.setInterval(100);
    QObject::connect(&timer, &QTimer::timeout, [&] {
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (!widget->isVisible()) continue;
            if (auto* dialog = qobject_cast<SendConfirmationDialog*>(widget)) {
                confirm_text = dialog->text();
                QAbstractButton* send_button = dialog->button(QMessageBox::Yes);
                send_button->setEnabled(true);
                send_button->click();
                return;
            }
            if (auto* message_box = qobject_cast<QMessageBox*>(widget)) {
                error_text = message_box->text();
                message_box->defaultButton()->click();
                return;
            }
        }
    });
    timer.start();
    uint256 new_txid;
    const bool bumped{walletModel.bumpFee(txid, new_txid)};
    timer.stop();

    QVERIFY2(error_text.isEmpty(), qPrintable(error_text));
    QCOMPARE(unlock_requests, 1);
    QVERIFY(confirm_text.contains("Do you want to increase the fee?"));
    QVERIFY(bumped);
    QVERIFY(node.context()->chain->isInMempool(new_txid));
    QVERIFY(!node.context()->chain->isInMempool(txid));
    // The wallet was unlocked for the bump only.
    QVERIFY(pq_wallet->IsLocked());
}

//! BTX sends only to P2MR. Other address types still decode, but the Send tab
//! must refuse them: a transaction that pays one can never relay, yet the
//! wallet would keep it and hold its inputs as spent.
void TestGUISendRefusesNonP2MR(interfaces::Node& node, const std::shared_ptr<CWallet>& wallet)
{
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    MiniGUI mini_gui(node, platformStyle.get());
    mini_gui.initModelForWallet(node, wallet, platformStyle.get());
    WalletModel& walletModel = *mini_gui.walletModel;
    QVBoxLayout* entries = mini_gui.sendCoinsDialog.findChild<QVBoxLayout*>("entries");
    SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
    QValidatedLineEdit* pay_to = entry->findChild<QValidatedLineEdit*>("payTo");
    entry->findChild<BitcoinAmountField*>("payAmount")->setValue(1 * COIN);

    const CPubKey pubkey{GenerateRandomKey().GetPubKey()};
    const std::vector<CTxDestination> non_p2mr{
        PKHash{pubkey},
        ScriptHash{CScript{} << OP_TRUE},
        WitnessV0KeyHash{pubkey},
        WitnessV0ScriptHash{CScript{} << OP_TRUE},
        WitnessV1Taproot{XOnlyPubKey{pubkey}},
        WitnessUnknown{3, std::vector<unsigned char>(32, 0x01)},
    };
    for (const CTxDestination& dest : non_p2mr) {
        const QString address{QString::fromStdString(EncodeDestination(dest))};
        QVERIFY2(IsValidDestinationString(address.toStdString()), qPrintable(address));
        QVERIFY2(!walletModel.validateAddress(address), qPrintable(address));

        // The field turns invalid and the entry does not validate, so Send stops here.
        pay_to->setText(address);
        QVERIFY2(!pay_to->isValid(), qPrintable(address));
        QVERIFY2(!entry->validate(node), qPrintable(address));

        SendCoinsRecipient recipient;
        recipient.address = address;
        recipient.amount = 1 * COIN;
        WalletModelTransaction transaction{QList<SendCoinsRecipient>{recipient}};
        QCOMPARE(walletModel.prepareTransaction(transaction, CCoinControl{}).status, WalletModel::InvalidAddress);
    }

    // A P2MR payee still passes the same checks.
    const QString p2mr_address{QString::fromStdString(EncodeDestination(P2MRPayee()))};
    QVERIFY(walletModel.validateAddress(p2mr_address));
    pay_to->setText(p2mr_address);
    QVERIFY(pay_to->isValid());
    QVERIFY(entry->validate(node));
}

void TestGUIWatchOnly(interfaces::Node& node, TestChain100Setup& test)
{
    const std::shared_ptr<CWallet>& wallet = SetupWatchOnlyWallet(node, test);

    // Create widgets and init models
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    MiniGUI mini_gui(node, platformStyle.get());
    mini_gui.initModelForWallet(node, wallet, platformStyle.get());
    WalletModel& walletModel = *mini_gui.walletModel;
    SendCoinsDialog& sendCoinsDialog = mini_gui.sendCoinsDialog;

    // Update walletModel cached balance which will trigger an update for the 'labelBalance' QLabel.
    walletModel.pollBalanceChanged();
    // Check balance in send dialog
    QVERIFY(walletModel.wallet().getBalance() > 5 * COIN);
    CompareBalance(walletModel, walletModel.wallet().getBalance(), sendCoinsDialog.findChild<QLabel*>("labelBalance"));

    // This wallet has no change descriptor. Pick a P2MR change address, as
    // the user would in coin control.
    sendCoinsDialog.getCoinControl()->destChange = WitnessV2P2MR{uint256{2}};

    // Time to reject "save" PSBT dialog ('SendCoins' locks the main thread until the dialog receives the event).
    QTimer timer;
    timer.setInterval(500);
    QObject::connect(&timer, &QTimer::timeout, [&](){
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (widget->inherits("QMessageBox") && widget->objectName().compare("psbt_copied_message") == 0) {
                QMessageBox* dialog = qobject_cast<QMessageBox*>(widget);
                QAbstractButton* button = dialog->button(QMessageBox::Discard);
                button->setEnabled(true);
                button->click();
                timer.stop();
                break;
            }
        }
    });
    timer.start(500);

    // Send tx and verify PSBT copied to the clipboard.
    QString error_text;
    QObject::connect(&walletModel, &WalletModel::message, [&](const QString&, const QString& text, unsigned int) { error_text = text; });
    SendCoins(*wallet.get(), sendCoinsDialog, P2MRPayee(), 5 * COIN, /*rbf=*/false, QMessageBox::Save);
    QVERIFY2(error_text.isEmpty(), qPrintable(error_text));
    auto find_psbt_dlg = []() -> PSBTOperationsDialog * {
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (widget->inherits("PSBTOperationsDialog")) {
                return qobject_cast<PSBTOperationsDialog*>(widget);
            }
        }
        return nullptr;
    };
    QTRY_VERIFY_WITH_TIMEOUT(find_psbt_dlg() != nullptr, 10000);
    auto* psbt_dlg = find_psbt_dlg();
    QVERIFY(psbt_dlg);
    psbt_dlg->copyToClipboard();
    psbt_dlg->close();
    const std::string& psbt_string = QApplication::clipboard()->text().toStdString();
    QVERIFY(!psbt_string.empty());

    // Decode psbt
    std::optional<std::vector<unsigned char>> decoded_psbt = DecodeBase64(psbt_string);
    QVERIFY(decoded_psbt);
    PartiallySignedTransaction psbt;
    std::string err;
    QVERIFY(DecodeRawPSBT(psbt, MakeByteSpan(*decoded_psbt), err));
}

void TestGUI(interfaces::Node& node)
{
    // Set up wallet and chain with 105 blocks (5 mature blocks for spending).
    TestChain100Setup test;
    for (int i = 0; i < 5; ++i) {
        test.CreateAndProcessBlock({}, GetScriptForDestination(PKHash(test.coinbaseKey.GetPubKey())));
    }
    auto wallet_loader = interfaces::MakeWalletLoader(*test.m_node.chain, *Assert(test.m_node.args));
    test.m_node.wallet_loader = wallet_loader.get();
    node.setContext(&test.m_node);

    // "Full" GUI tests, use descriptor wallet
    const std::shared_ptr<CWallet>& desc_wallet = SetupDescriptorsWallet(node, test);
    TestGUI(node, desc_wallet);

    // Fee bump on a locked P2MR wallet, funded from the descriptor wallet
    TestGUIBumpFeeLocked(node, desc_wallet);

    // The Send tab refuses non-P2MR payees
    TestGUISendRefusesNonP2MR(node, desc_wallet);

    // Watch-only wallet test
    // Verify PSBT creation.
    TestGUIWatchOnly(node, test);
}

} // namespace

void WalletTests::walletTests()
{
#ifdef Q_OS_MACOS
    if (QApplication::platformName() == "minimal") {
        // Disable for mac on "minimal" platform to avoid crashes inside the Qt
        // framework when it tries to look up unimplemented cocoa functions,
        // and fails to handle returned nulls
        // (https://bugreports.qt.io/browse/QTBUG-49686).
        qWarning() << "Skipping WalletTests on mac build with 'minimal' platform set due to Qt bugs. To run AppTests, invoke "
                      "with 'QT_QPA_PLATFORM=cocoa test_btx-qt' on mac, or else use a linux or windows build.";
        return;
    }
#endif
    TestGUI(m_node);
}

void WalletTests::decomposeTransactionWithoutTransparentInputs()
{
    // An unshield has an empty transparent vin. MakeWalletTx() then leaves
    // txin_is_mine empty and the wallet reports a debit of zero.
    const CTxDestination mine_dest{WitnessV2P2MR{uint256::ONE}};
    const CTxDestination other_dest{WitnessV2P2MR{uint256{2}}};

    CMutableTransaction mtx;
    mtx.vout.emplace_back(5 * COIN, GetScriptForDestination(mine_dest));
    mtx.vout.emplace_back(3 * COIN, GetScriptForDestination(other_dest));

    interfaces::WalletTx wtx;
    wtx.tx = MakeTransactionRef(mtx);
    wtx.txout_is_mine = {ISMINE_SPENDABLE, ISMINE_NO};
    wtx.txout_is_change = {false, false};
    wtx.txout_address = {mine_dest, other_dest};
    wtx.txout_address_is_mine = {ISMINE_SPENDABLE, ISMINE_NO};
    wtx.credit = 5 * COIN;
    wtx.debit = 0;
    wtx.change = 0;
    wtx.time = 0;
    wtx.is_coinbase = false;

    // Only the output that pays this wallet is listed, as a receive. The
    // output that pays another wallet is not listed as a send from this one.
    QList<TransactionRecord> parts = TransactionRecord::decomposeTransaction(wtx);
    QCOMPARE(static_cast<int>(parts.size()), 1);
    QCOMPARE(parts[0].type, TransactionRecord::RecvWithAddress);
    QCOMPARE(parts[0].idx, 0);
    QCOMPARE(parts[0].credit, 5 * COIN);
    QCOMPARE(parts[0].debit, CAmount{0});
    QCOMPARE(parts[0].address, EncodeDestination(mine_dest));

    // A wallet address with no address book entry is flagged as change. With
    // no input from this wallet, the payment to it is still a receive.
    wtx.txout_is_change = {true, false};
    parts = TransactionRecord::decomposeTransaction(wtx);
    QCOMPARE(static_cast<int>(parts.size()), 1);
    QCOMPARE(parts[0].type, TransactionRecord::RecvWithAddress);
    QCOMPARE(parts[0].idx, 0);
    QCOMPARE(parts[0].credit, 5 * COIN);

    // The same outputs funded by a transparent input of this wallet still list
    // the payment to the other wallet as a send, with the fee added to it.
    mtx.vin.emplace_back(COutPoint{Txid::FromUint256(uint256::ONE), 0});
    wtx.tx = MakeTransactionRef(mtx);
    wtx.txin_is_mine = {ISMINE_SPENDABLE};
    wtx.debit = 9 * COIN;
    parts = TransactionRecord::decomposeTransaction(wtx);
    QCOMPARE(static_cast<int>(parts.size()), 1);
    QCOMPARE(parts[0].type, TransactionRecord::SendToAddress);
    QCOMPARE(parts[0].idx, 1);
    QCOMPARE(parts[0].debit, -4 * COIN);
}
