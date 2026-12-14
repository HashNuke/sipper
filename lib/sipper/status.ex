defmodule Sipper.Status do
  @moduledoc false

  # OTP may include the current message, reason and sys debug log as
  # well as state. Preserve the format_status/1 keys without payloads.
  @spec redact(map()) :: map()
  def redact(status) do
    Map.new(status, fn
      {:log, _} -> {:log, []}
      {key, _} -> {key, :redacted}
    end)
  end

  # OTP formats exception stack frames separately from format_status/1.
  # A function clause error may embed every callback argument in a frame.
  @spec __before_compile__(Macro.Env.t()) :: Macro.t()
  defmacro __before_compile__(env) do
    callbacks = [init: 1, handle_call: 3, handle_cast: 2, handle_info: 2, handle_continue: 2]

    definitions =
      for {name, arity} <- callbacks,
          Module.defines?(env.module, {name, arity}, :def) do
        args = Macro.generate_arguments(arity, __MODULE__)

        quote do
          defoverridable [{unquote(name), unquote(arity)}]
          @impl true
          def unquote(name)(unquote_splicing(args)) do
            super(unquote_splicing(args))
          catch
            kind, _ -> Sipper.Status.fail(kind, __STACKTRACE__)
          end
        end
      end

    {:__block__, [], definitions}
  end

  @spec __using__(keyword()) :: Macro.t()
  defmacro __using__(_opts) do
    quote do
      @before_compile Sipper.Status
      @impl true
      @spec terminate(term(), term()) :: :ok
      def terminate(_reason, _state), do: Sipper.Status.hide_mailbox()
    end
  end

  # OTP proc_lib reports include queued messages separately from the
  # GenServer report. At finite error_logger depth OTP receives messages
  # directly. Discard only the queue present when this server terminates.
  @spec hide_mailbox() :: :ok
  def hide_mailbox do
    :erlang.process_flag(:sensitive, true)

    case :error_logger.get_format_depth() do
      :unlimited ->
        :ok

      _ ->
        {:message_queue_len, n} = Process.info(self(), :message_queue_len)
        discard(n)
    end
  end

  @spec discard(non_neg_integer()) :: :ok
  defp discard(0), do: :ok

  defp discard(n) do
    receive do
      _ -> discard(n - 1)
    after
      0 -> :ok
    end
  end

  @spec fail(:error | :exit | :throw, Exception.stacktrace()) :: no_return()
  def fail(kind, trace) do
    frames =
      for {module, function, args, location} <- trace do
        arity = if is_list(args), do: length(args), else: args
        {module, function, arity, Keyword.take(location, [:file, :line])}
      end

    :erlang.raise(kind, :redacted, frames)
  end
end
