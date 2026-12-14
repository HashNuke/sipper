[path] = System.argv()

{:local, {:bye, :confirmed, _}} =
  path |> Path.join("tone.ulaw") |> File.read!() |> Morse.Managed.play()

IO.puts("Managed 602 connected and confirmed BYE")
