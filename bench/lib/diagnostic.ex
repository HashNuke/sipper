defmodule SipperBench.Diagnostic do
  @moduledoc false

  alias Sipper.{Address, Dialog, Digest, Message, OfferAnswer, Transaction, URI}

  @type cost :: %{
          iterations: pos_integer(),
          elapsed_ns: non_neg_integer(),
          reductions: non_neg_integer(),
          allocated_words: non_neg_integer(),
          traced_calls: pos_integer()
        }
  @type timing :: %{function: binary(), calls: non_neg_integer(), microseconds: non_neg_integer()}
  @uri "sip:b1-0@127.0.0.1:5068;transport=udp"
  @addr "Caller <sip:600@127.0.0.1:5060>;tag=local"
  @wire Enum.join(
          [
            "INVITE #{@uri} SIP/2.0",
            "Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-fixture",
            "From: #{@addr}",
            "To: <#{@uri}>",
            "Call-ID: fixed@127.0.0.1",
            "CSeq: 1 INVITE",
            "Max-Forwards: 70",
            "Content-Length: 0",
            "",
            ""
          ],
          "\r\n"
        )

  @targets [
    {Sipper.Endpoint, :purge_invite_acks, 2},
    {Sipper.Endpoint, :retain_ack_routes, 3},
    {Sipper.Endpoint, :retire_dialogs, 3},
    {Sipper.Account, :retire_monitored_call, 4}
  ]

  @spec run(binary(), 1..100) :: :ok
  def run(mode, rate) do
    trial = SipperBench.Trial.new("outbound", rate, 180)
    work = fn -> SipperBench.Runner.run(trial) end

    case mode do
      "plain" ->
        :ok = work.()

      "timed" ->
        scanner = Task.async(fn -> scan([], 0) end)
        timings = profile_targets(work)
        send(scanner.pid, :stop)
        {rows, count} = Task.await(scanner)
        IO.puts(JSON.encode!(%{hotspots: timings, mailboxes: rows, scans: count}))
    end
  end

  @spec fixtures(1..20_000) :: %{atom() => cost()}
  def fixtures(n) when n in 1..20_000 do
    msg = Message.parse!(@wire)

    ok =
      Message.response(msg, 200, "OK")
      |> Message.put("To", "<#{@uri}>;tag=remote")
      |> Message.put("Contact", "<#{@uri}>")
      |> Message.put("Record-Route", "<sip:127.0.0.1:5070;lr>")

    tx = Transaction.client(msg)
    dialog = Dialog.from_response(msg, ok)

    challenge = %Digest{
      realm: "bench.invalid",
      nonce: "fixed",
      algorithm: "SHA-256",
      qop: ["auth"]
    }

    cred = %{username: "bench", password: "synthetic", realm: "bench.invalid"}

    operations = [
      parse: fn -> %Message{} = Message.parse!(@wire) end,
      encode: fn -> msg |> Message.encode() |> IO.iodata_to_binary() end,
      uri: fn -> %URI{} = URI.parse(@uri) end,
      address: fn -> %Address{} = Address.parse(@addr) end,
      transaction: fn -> {%{state: :accepted}, _} = Transaction.receive_response(tx, ok) end,
      dialog: fn -> %{request_uri: @uri} = Dialog.routing(dialog) end,
      digest: fn ->
        "Digest " <> _ =
          Digest.authorization(challenge, cred, "INVITE", @uri, cnonce: "fixed", nc: 1)
      end,
      offer_answer: &exchange/0
    ]

    Map.new(operations, fn {name, op} -> {name, measure(op, n)} end)
  end

  @spec exchange() :: binary()
  defp exchange do
    {:ok, pending} =
      OfferAnswer.remote_offer(OfferAnswer.new(:call), :exchange, "v=0\r\n", "application/sdp")

    {:ok, _, body} =
      OfferAnswer.answer(pending, :exchange, "v=0\r\ns=answer\r\n", "application/sdp")

    body
  end

  @spec invoke((-> term())) :: term()
  def invoke(op), do: op.()

  @spec repeat((-> term()), non_neg_integer()) :: :ok
  defp repeat(_, 0), do: :ok

  defp repeat(op, n) do
    invoke(op)
    repeat(op, n - 1)
  end

  @spec reductions() :: non_neg_integer()
  defp reductions, do: elem(Process.info(self(), :reductions), 1)

  @spec measure((-> term()), pos_integer()) :: cost()
  defp measure(op, n) do
    repeat(op, 10)
    r = reductions()
    start = System.monotonic_time(:nanosecond)
    repeat(op, n)
    elapsed = System.monotonic_time(:nanosecond) - start
    used = reductions() - r
    {^n, words} = allocations(op, n)

    %{
      iterations: n,
      elapsed_ns: elapsed,
      reductions: used,
      allocated_words: words,
      traced_calls: n
    }
  end

  @spec allocations((-> term()), pos_integer()) :: {non_neg_integer(), non_neg_integer()}
  defp allocations(op, n) do
    mfa = {__MODULE__, :invoke, 1}
    session = :trace.session_create(:fixture, self(), [])

    try do
      1 = :trace.process(session, self(), true, [:call])
      1 = :trace.function(session, mfa, true, [:call_memory])
      repeat(op, n)
      {:call_memory, entries} = :trace.info(session, mfa, :call_memory)
      {_, calls, words} = List.keyfind(entries, self(), 0)
      {calls, words}
    after
      :trace.session_destroy(session)
    end
  end

  @spec profile_targets((-> :ok)) :: [timing()]
  def profile_targets(work), do: profile(@targets, work)

  @spec profile([mfa()], (-> :ok)) :: [timing()]
  def profile(targets, work) do
    session = :trace.session_create(:hotspots, self(), [])

    try do
      :trace.process(session, :all, true, [:call])

      for {mod, _, _} = mfa <- targets do
        Code.ensure_loaded!(mod)
        1 = :trace.function(session, mfa, true, [:call_time])
      end

      :ok = work.()
      Enum.map(targets, &totals(session, &1))
    after
      :trace.session_destroy(session)
    end
  end

  @spec totals(term(), mfa()) :: timing()
  defp totals(session, {mod, name, arity} = mfa) do
    {:call_time, entries} = :trace.info(session, mfa, :call_time)

    Enum.reduce(
      entries,
      %{function: "#{inspect(mod)}.#{name}/#{arity}", calls: 0, microseconds: 0},
      fn {_, n, s, us}, acc ->
        %{acc | calls: acc.calls + n, microseconds: acc.microseconds + s * 1_000_000 + us}
      end
    )
  end

  @type mailbox :: %{
          initial: binary(),
          queued: non_neg_integer(),
          process: binary(),
          at_ms: integer()
        }
  @spec mailbox(pid()) :: mailbox() | nil
  def mailbox(pid) do
    case Process.info(pid, [:message_queue_len, :initial_call]) do
      [message_queue_len: n, initial_call: {mod, name, arity}] ->
        %{
          initial: "#{inspect(mod)}.#{name}/#{arity}",
          queued: n,
          process: inspect(pid),
          at_ms: System.monotonic_time(:millisecond)
        }

      _ ->
        nil
    end
  end

  @spec mailboxes() :: [mailbox()]
  def mailboxes do
    Enum.reduce(Process.list(), [], fn pid, rows ->
      case mailbox(pid) do
        %{queued: n} = row when n > 0 -> top([row | rows])
        _ -> rows
      end
    end)
  end

  @spec top([mailbox()]) :: [mailbox()]
  defp top(rows), do: rows |> Enum.sort_by(& &1.queued, :desc) |> Enum.take(5)

  @spec scan([mailbox()], non_neg_integer()) :: {[mailbox()], non_neg_integer()}
  defp scan(best, n) do
    receive do
      :stop -> {best, n}
    after
      1_000 -> scan(top(mailboxes() ++ best), n + 1)
    end
  end
end
