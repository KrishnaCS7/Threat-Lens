import pandas as pd


df = pd.read_csv("capture/packets.csv")


df["Timestamp"] = pd.to_datetime(df["Timestamp"])
df["Time_Window"] = df["Timestamp"].dt.floor("1s")

grouped = df.groupby(
    ["Time_Window", "Source IP", "Protocol"]
).agg(
    Packet_Count=("Source IP", "count"),
    Total_Bytes=("Packet Size", "sum"),
    Avg_TTL=("TTL", "mean"),
    Unique_Destination_Port=(
        "Destination Port",
        "nunique"
    )

).reset_index()


grouped.to_csv(
    "capture/flows.csv",
    index=False
)
print(grouped)
