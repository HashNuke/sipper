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
end
