
# models.py - Architecture reconstruite depuis checkpoint exact
import torch
import torch.nn as nn
from transformers import BertModel


class BertLSTMModel(nn.Module):
    def __init__(self, bert_name, lstm_hidden=256, lstm_layers=2, dropout=0.3):
        super().__init__()
        self.bert = BertModel.from_pretrained(bert_name)
        bert_dim  = self.bert.config.hidden_size
        self.lstm = nn.LSTM(
            bert_dim, lstm_hidden, lstm_layers,
            batch_first=True, bidirectional=True,
            dropout=dropout if lstm_layers > 1 else 0,
        )
        self.dropout    = nn.Dropout(dropout)
        self.classifier = nn.Sequential(
            nn.Linear(lstm_hidden * 2, 128),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(128, 2)
        )

    def forward(self, input_ids, attention_mask):
        out       = self.bert(input_ids=input_ids,
                              attention_mask=attention_mask)
        seq       = out.last_hidden_state
        lstm_o, _ = self.lstm(seq)
        mask_e    = attention_mask.unsqueeze(-1).float()
        pooled    = (lstm_o * mask_e).sum(1) / mask_e.sum(1).clamp(min=1e-9)
        return self.classifier(self.dropout(pooled))


class CNNBiGRUModel(nn.Module):
    def __init__(self, vocab_size=30000, embed_dim=128, max_len=256,
                 cnn_filters=128, kernel_sizes=[3, 4, 5],
                 gru_hidden=128, gru_layers=2, dropout=0.4):
        super().__init__()
        self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=0)

        # Sequential avec Conv1d uniquement (pas de BatchNorm)
        # → clés : convs.0.0.weight / convs.0.0.bias
        self.convs = nn.ModuleList([
            nn.Sequential(nn.Conv1d(embed_dim, cnn_filters, k))
            for k in kernel_sizes
        ])

        # input_size = cnn_filters * len(kernel_sizes) = 128 * 3 = 384
        # → correspond à bigru.weight_ih_l0 shape [384, 384]
        self.bigru = nn.GRU(
            cnn_filters * len(kernel_sizes),
            gru_hidden, gru_layers,
            batch_first=True, bidirectional=True,
            dropout=dropout if gru_layers > 1 else 0
        )

        # layer_norm sur gru_hidden * 2 = 256
        self.layer_norm = nn.LayerNorm(gru_hidden * 2)

        self.dropout    = nn.Dropout(dropout)

        # classifier 256 → 128 → 2
        self.classifier = nn.Sequential(
            nn.Linear(gru_hidden * 2, 128),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(128, 2)
        )

    def forward(self, input_ids):
        x = self.embedding(input_ids).permute(0, 2, 1)  # [B, embed, L]

        # Max-pool chaque conv → [B, cnn_filters] × 3
        conv_outs = []
        for conv in self.convs:
            c = torch.relu(conv(x))                      # [B, filters, L']
            c = torch.max_pool1d(c, c.size(2)).squeeze(2)  # [B, filters]
            conv_outs.append(c)

        # Concaténer → [B, filters*3] puis unsqueeze → [B, 1, filters*3]
        x      = torch.cat(conv_outs, dim=1).unsqueeze(1)  # [B, 1, 384]
        out, _ = self.bigru(x)                              # [B, 1, 256]
        pooled = out[:, -1, :]                              # [B, 256]
        pooled = self.layer_norm(pooled)
        return self.classifier(self.dropout(pooled))
